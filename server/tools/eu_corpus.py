"""eu_corpus — retrieval sul corpus normativo UE (RAG documentale).

Proxy leggero verso il micro-servizio `rag-search` (container dello stack, #603), che tiene
il modello di embedding residente e interroga pgvector. Il gateway resta
leggero (niente torch). Ritorna passaggi citabili (documento+versione+pagina).

URL del servizio da env `EU_RAG_SEARCH_URL` (default: il container `rag-search`
sulla rete interna, mai un host fuori dallo stack).
"""
import json
import os
import time
import urllib.parse
import urllib.request
import uuid

_BASE = os.environ.get("EU_RAG_SEARCH_URL", "http://rag-search:7900").rstrip("/")
_TIMEOUT = float(os.environ.get("EU_RAG_SEARCH_TIMEOUT", "15"))
DEFAULT_COLLECTION = "eu-normativa"
# L'ingest può essere lento (estrazione+embedding di un PDF grande).
_INGEST_TIMEOUT = float(os.environ.get("EU_RAG_INGEST_TIMEOUT", "300"))
_TOKEN_FILE = os.environ.get("EU_RAG_INGEST_TOKEN_FILE", "/datadir/eu-rag-ingest-token")


def _token_and_source() -> "tuple[str, str | None]":
    tok = os.environ.get("EU_RAG_INGEST_TOKEN")
    if tok:
        return tok, "env"
    if os.path.isfile(_TOKEN_FILE):
        try:
            with open(_TOKEN_FILE) as f:
                tok = f.read().strip()
        except OSError:
            tok = ""
        if tok:
            return tok, "file"
    return "", None


def _ingest_token() -> str:
    tok, _ = _token_and_source()
    if not tok:
        # What to do, not only what is missing (clodia-platform#499). The file
        # is read on every call: putting it in place needs no restart.
        raise RuntimeError(
            "token di ingest non disponibile: imposta EU_RAG_INGEST_TOKEN "
            f"(e riavvia il gateway) oppure scrivi il token nel file {_TOKEN_FILE} "
            "(EU_RAG_INGEST_TOKEN_FILE), letto a ogni chiamata")
    return tok


def ingest_token_status() -> dict:
    """Whether the ingest token is provisioned, and from where — NEVER its
    value (clodia-platform#499). Read by `runtime.health`."""
    tok, source = _token_and_source()
    return {"present": bool(tok), "source": source,
            "env": "EU_RAG_INGEST_TOKEN", "file": _TOKEN_FILE}


def _read_headers() -> dict:
    """The service token on READS too (#600): a topic's collection (`topic-*`)
    is private on the LAN. Without a token (dev) the public corpus still works."""
    try:
        return {"Authorization": f"Bearer {_ingest_token()}"}
    except RuntimeError:
        return {}


def _get(url: str) -> dict:
    req = urllib.request.Request(url, headers=_read_headers())
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
        return json.load(resp)


def _post_json(path: str, body: dict, timeout: float | None = None) -> dict:
    req = urllib.request.Request(
        f"{_BASE}{path}", data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {_ingest_token()}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout or _INGEST_TIMEOUT) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"eu-rag {path} HTTP {e.code}: "
                           f"{e.read().decode('utf-8', 'ignore')[:200]}")
    except urllib.error.URLError as e:
        raise RuntimeError(f"eu-rag {path} irraggiungibile ({_BASE}): {e.reason}")


def _refuse_tombstoned(collection: str) -> None:
    """The single choke point (#671): every path of this client that writes a
    collection, and can therefore create it in the service, refuses a name
    deleted on purpose — whoever calls it, provisioners and indexers included."""
    from .. import data_catalog
    data_catalog.refuse_tombstoned("rag", collection)


def ingest_text(collection: str, name: str, text: str, *, version: str = "1",
                source: str = "", provenance: str = "untrusted", tier: str | None = None,
                supersede: bool = True, url: str | None = None) -> dict:
    """Text as one document of `collection`, with its provenance (#600).
    `url` is stored as the document's source URL (rag-search >= 0.5.0)."""
    _refuse_tombstoned(collection)
    body = {"collection": collection, "name": name, "version": version, "text": text,
            "source": source, "provenance": provenance, "tier": tier,
            "supersede": bool(supersede)}
    if url:
        body["url"] = url
    return _post_json("/ingest_text", body)


def set_collection_tier(collection: str, tier: str) -> dict:
    """Set `collection`'s tier, creating it if needed: only the topic index
    uses it, to follow its topic's tier (#599)."""
    _refuse_tombstoned(collection)
    _tier_cache["at"] = 0.0
    return _post_json("/collections/tier", {"collection": collection, "tier": tier}, _TIMEOUT)


def drop_collection(collection: str) -> dict:
    _tier_cache["at"] = 0.0
    return _post_json("/collections/drop", {"collection": collection}, _TIMEOUT)


def search(query: str, k: int = 5, doc: str | None = None,
           collection: str = DEFAULT_COLLECTION) -> dict:
    """Cerca in una collection del corpus RAG (semantico, multilingue IT/EN).

    Returns {"query", "results": [{name, version, section, page, score, text}]}.
    Ogni risultato è una citazione: cita documento+versione+pagina e leggi il
    testo per intero prima di affermare una regola (retrieval ≠ verità).
    """
    params = {"q": query, "k": max(1, min(int(k), 20)), "collection": collection}
    if doc:
        params["doc"] = doc
    url = f"{_BASE}/search?" + urllib.parse.urlencode(params)
    try:
        return _get(url)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"eu-rag-search HTTP {e.code}: {e.read().decode('utf-8', 'ignore')[:200]}")
    except urllib.error.URLError as e:
        raise RuntimeError(f"eu-rag-search irraggiungibile ({_BASE}): {e.reason}")


def list_documents(collection: str = DEFAULT_COLLECTION) -> dict:
    """Elenca i documenti di una collection (nome, versione, status, n. chunk)."""
    url = f"{_BASE}/documents?" + urllib.parse.urlencode({"collection": collection})
    try:
        return _get(url)
    except urllib.error.URLError as e:
        raise RuntimeError(f"eu-rag-search irraggiungibile ({_BASE}): {getattr(e, 'reason', e)}")


def list_chunks(collection: str, name: str, version: str | None = None,
                limit: int = 50, offset: int = 0) -> dict:
    """The chunks of one document, in reading order (rag-search >= 0.5.0,
    clodia-platform#671). LookupError when the document does not exist."""
    params = {"collection": collection, "name": name, "limit": int(limit),
              "offset": int(offset)}
    if version:
        params["version"] = version
    url = f"{_BASE}/chunks?" + urllib.parse.urlencode(params)
    try:
        return _get(url)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise LookupError(f"documento '{name}' non presente in '{collection}'") from e
        raise RuntimeError(f"eu-rag chunks HTTP {e.code}: "
                           f"{e.read().decode('utf-8', 'ignore')[:200]}") from e
    except urllib.error.URLError as e:
        raise RuntimeError(f"eu-rag-search irraggiungibile ({_BASE}): {e.reason}") from e


def export_rows(collection: str):
    """Every row of `collection` (rag-search >= 0.5.0 `GET /export`), one dict
    at a time: {type: collection|document|chunk, ...}. Token required. The
    pre-delete export of clodia-platform#671 reads it."""
    url = f"{_BASE}/export?" + urllib.parse.urlencode({"collection": collection})
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {_ingest_token()}"})
    try:
        resp = urllib.request.urlopen(req, timeout=_INGEST_TIMEOUT)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"eu-rag export HTTP {e.code}: "
                           f"{e.read().decode('utf-8', 'ignore')[:200]}") from e
    except urllib.error.URLError as e:
        raise RuntimeError(f"eu-rag export irraggiungibile ({_BASE}): {e.reason}") from e
    with resp:
        for line in resp:
            line = line.strip()
            if line:
                yield json.loads(line)


def collections() -> dict:
    """Elenca le collection con tier e conteggi."""
    try:
        return _get(f"{_BASE}/collections")
    except urllib.error.URLError as e:
        raise RuntimeError(f"eu-rag-search irraggiungibile ({_BASE}): {getattr(e, 'reason', e)}")


def create_collection(collection: str, tier: str = "SEAL-1",
                      description: str | None = None) -> dict:
    """Crea una collection RAG (rag-search ≥ 0.4.0: `POST /collections`, JSON).
    Una collection esistente tiene il suo tier: crearla non lo cambia."""
    _refuse_tombstoned(collection)
    _tier_cache["at"] = 0.0
    return _post_json("/collections", {"collection": collection, "tier": tier}, _TIMEOUT)


_tier_cache: dict = {"at": 0.0, "map": {}}


def collection_tier(collection: str) -> str:
    """Tier (SEAL-N) di una collection, con cache 30s. Default SEAL-0 se ignota
    (fail-safe verso il tier più basso: l'ACL read/write resta comunque il gate)."""
    now = time.time()
    if now - _tier_cache["at"] > 30:
        try:
            m = {c["collection"]: c.get("tier", "SEAL-0")
                 for c in collections().get("collections", [])}
            _tier_cache.update(at=now, map=m)
        except Exception:  # noqa: BLE001 — su errore infra riusa la cache
            pass
    return _tier_cache["map"].get(collection, "SEAL-0")


def remove(doc_name: str, version: str | None = None,
           collection: str = DEFAULT_COLLECTION) -> dict:
    """Rimuove un documento da una collection (o una sua versione). Distruttivo."""
    fields = {"name": doc_name, "collection": collection}
    if version:
        fields["version"] = version
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(
        f"{_BASE}/remove", data=data, method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "Authorization": f"Bearer {_ingest_token()}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"eu-rag remove HTTP {e.code}: {e.read().decode('utf-8', 'ignore')[:200]}")
    except urllib.error.URLError as e:
        raise RuntimeError(f"eu-rag remove irraggiungibile ({_BASE}): {e.reason}")


def _multipart(fields: dict, file_field: str, filename: str, content: bytes) -> tuple[bytes, str]:
    """Costruisce un body multipart/form-data (solo stdlib)."""
    boundary = "----eucorpus" + uuid.uuid4().hex
    crlf = b"\r\n"
    buf = []
    for k, v in fields.items():
        if v is None:
            continue
        buf.append(b"--" + boundary.encode())
        buf.append(f'Content-Disposition: form-data; name="{k}"'.encode())
        buf.append(b"")
        buf.append(str(v).encode())
    buf.append(b"--" + boundary.encode())
    buf.append(f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"'.encode())
    buf.append(b"Content-Type: application/pdf")
    buf.append(b"")
    buf.append(content)
    buf.append(b"--" + boundary.encode() + b"--")
    buf.append(b"")
    return crlf.join(buf), boundary


def ingest_bytes(content: bytes, filename: str, doc_name: str, version: str,
                 url: str | None = None, supersede: bool = False,
                 collection: str = DEFAULT_COLLECTION,
                 provenance: str = "untrusted") -> dict:
    """Invia un PDF (byte) al micro-servizio per l'ingest in una collection.

    Chiamato server-side dal gateway dopo aver letto il file dal topic (i byte
    NON passano dal modello). Ritorna {status, collection, name, version, chunks}.
    """
    _refuse_tombstoned(collection)
    body, boundary = _multipart(
        {"name": doc_name, "version": version, "url": url, "collection": collection,
         "supersede": "true" if supersede else "false", "provenance": provenance},
        "file", filename, content,
    )
    req = urllib.request.Request(
        f"{_BASE}/ingest", data=body, method="POST",
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Authorization": f"Bearer {_ingest_token()}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=_INGEST_TIMEOUT) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"eu-rag ingest HTTP {e.code}: {e.read().decode('utf-8', 'ignore')[:200]}")
    except urllib.error.URLError as e:
        raise RuntimeError(f"eu-rag ingest irraggiungibile ({_BASE}): {e.reason}")

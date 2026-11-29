"""Il perimetro risponde a UNA domanda, e la risponde per tutte e tre le ragioni.

Un verbo può chiedere un umano per tre motivi diversi (`main.call_tool`):

    globale      il verbo è pericoloso per chiunque (`gate.is_gated`)
    per-agente   è pericoloso per QUESTO agente (`gated_tools`)
    fuori profilo lo può raggiungere ma non lo dichiara (`profile_tools`)

Sono domande distinte, e restano distinte nel testo della card. Ma una sola di
esse chiede «dove sta andando questa roba», e a quella la whitelist ha già
risposto — regola dell'owner del 17 ago 2026, citata in `main._context_gate_needed`:

    «se la destinazione è censita in whitelist allora va considerata come parte
     del perimetro e non deve essere un segnale che fa scattare il gate»

Applicata al gate di contesto (#217) e al gate GLOBALE (#210), non alle altre
due. Conseguenza misurata in `SEAL-1/risoluzione-issue-clodia` e riportata in
clodia-platform#254: `clodia` non dichiara `github.push` fra i suoi
`profile_tools` (config.yaml), quindi ogni push verso un repository **già in
whitelist** produceva una card nuova — indistinguibile da un push verso una
destinazione mai vista. Lo stesso accade a chiunque abbia ancora `github.*` nei
propri `gated_tools` nella copia del gateway, dopo che il seed li ha rimossi il
17 ago: la deriva fra le due copie riproduceva il sintomo da sola.

`web.post` NON è coperto, di proposito: `egress._http()` riduce la destinazione a
`schema://host/` e scarta il path, quindi «host censito» non promette quello che
promette «repository censito».
"""
from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import patch

from . import egress, gate

try:
    from . import main as _main
    _MAIN_IMPORT_ERROR: Exception | None = None
except Exception as _e:  # noqa: BLE001 — `server.main` dipende da `mcp`, non
    # installato in ogni ambiente (v. docstring di `TheShortCircuitIsGoneTests`)
    _main = None
    _MAIN_IMPORT_ERROR = _e


def _perimetro(verb: str, arguments: dict, *regole: str) -> bool:
    """`destinations_already_allowed` con una whitelist finta: è la stessa
    funzione che usa il dispatch, non una sua imitazione."""
    with patch.object(egress, "effective_uris", lambda *_a, **_k: list(regole)):
        return egress.destinations_already_allowed(verb, arguments)


_PUSH = {"repo": "https://github.com/r-clodia/clodia-logic"}
_R_CLODIA = "https://github.com/r-clodia/"


class PerimeterAnswersTests(unittest.TestCase):
    """A QUALI gate il perimetro può rispondere."""

    def test_outward_verbs_are_the_ones_it_answers(self):
        for v in ("github.push", "github.pull_request"):
            with self.subTest(verbo=v):
                self.assertTrue(gate.perimeter_answers(v))

    def test_system_and_walls_are_not_about_a_destination(self):
        """`agents.grant_tool` non va da nessuna parte: cambia le regole. Nessuna
        whitelist di destinazioni ha qualcosa da dire su di esso."""
        for v in ("agents.grant_tool", "topic.remote_add", "topic.add_participant",
                  "settings.set", "packs.remove"):
            with self.subTest(verbo=v):
                self.assertFalse(gate.perimeter_answers(v))

    def test_web_post_stays_outside_the_shortcut(self):
        """La whitelist HTTP censisce un host, non un path: `_http()` il path lo
        butta. Approvare `https://x.it/` non è approvare `https://x.it/qualunque`,
        e un corpo POST arbitrario è esattamente ciò che cambia fra i due."""
        self.assertEqual(gate.gate_class("web.post"), gate.GATE_OUTWARD)
        self.assertFalse(gate.perimeter_answers("web.post"))

    def test_a_verb_that_is_not_gated_at_all(self):
        self.assertFalse(gate.perimeter_answers("github.clone"))


class NeedsConsentTests(unittest.TestCase):
    """La decisione composta: le tre ragioni più il perimetro."""

    def test_no_reason_no_card(self):
        self.assertFalse(gate.needs_consent(
            "github.clone", globally_gated=False, agent_gated=False,
            off_profile=False, perimeter_ok=False))

    def test_the_global_gate_yields_to_the_perimeter(self):
        """Già vero prima di #254 (#210): resta vero, ed è la riga che dice che
        non l'abbiamo perso per strada."""
        self.assertFalse(gate.needs_consent(
            "github.push", globally_gated=True, agent_gated=False,
            off_profile=False, perimeter_ok=_perimetro("github.push", _PUSH, _R_CLODIA)))

    def test_the_per_agent_gate_yields_too(self):
        """La copia del gateway può ancora elencare `github.*` fra i `gated_tools`
        di un dev: il seed li ha rimossi il 17 ago, la copia autorevole si scrive
        alla registrazione. Con la deriva il sintomo tornava intero."""
        self.assertFalse(gate.needs_consent(
            "github.push", globally_gated=True, agent_gated=True,
            off_profile=False, perimeter_ok=_perimetro("github.push", _PUSH, _R_CLODIA)))

    def test_outside_the_profile_yields_too(self):
        """Il caso di clodia in clodia-platform#254: `github.push` non è nel suo
        `profile_tools`, quindi la card scattava a ogni push verso un repository
        che il perimetro aveva già approvato."""
        self.assertFalse(gate.needs_consent(
            "github.pull_request", globally_gated=True, agent_gated=False,
            off_profile=True,
            perimeter_ok=_perimetro("github.pull_request",
                                    {"repo": "https://github.com/r-clodia/clodia-tools",
                                     "head": "x", "title": "t"}, _R_CLODIA)))

    def test_outside_the_perimeter_every_reason_still_asks(self):
        """Fuori whitelist il gate resta: è lì che il confine si sposta."""
        fuori = _perimetro("github.push",
                           {"repo": "https://github.com/altro-owner/segreti"}, _R_CLODIA)
        for ragione in ("globally_gated", "agent_gated", "off_profile"):
            with self.subTest(ragione=ragione):
                self.assertTrue(gate.needs_consent(
                    "github.push", perimeter_ok=fuori,
                    **{r: r == ragione for r in
                       ("globally_gated", "agent_gated", "off_profile")}))

    def test_a_walls_verb_is_asked_even_with_a_whitelisted_destination(self):
        """`perimeter_ok` non arriva mai True qui (nessuna destinazione), ma la
        regola non deve dipendere da quel dettaglio: se domani un verbo `walls`
        acquistasse una destinazione, il gate sui muri resterebbe."""
        self.assertTrue(gate.needs_consent(
            "topic.remote_add", globally_gated=True, agent_gated=False,
            off_profile=False, perimeter_ok=True))

    def test_widening_the_whitelist_is_never_covered_by_the_whitelist(self):
        """`egress.allow` è `outward` e non ha destinazione: il verbo che ALLARGA
        il perimetro non può essere assolto dal perimetro che allarga."""
        self.assertFalse(_perimetro("egress.allow", {"uri": "mailto:x@y.it"}, "*"))
        # Passare `perimeter_ok=False` non proverebbe NULLA su needs_consent: con
        # una ragione attiva e il perimetro insoddisfatto chiede in ogni caso, e
        # il test resterebbe verde anche se la regola cambiasse. La domanda vera è
        # se resiste a `perimeter_ok=True` — cioè al giorno in cui `spec_for`
        # darà una destinazione a questi verbi, che un `uri` fra gli argomenti lo
        # hanno già. Finché la risposta sta solo nell'ASSENZA di una spec, la
        # protezione è accidentale e non è quella che il docstring promette.
        for verbo in ("egress.allow", "ingress.allow"):
            with self.subTest(verbo=verbo):
                self.assertFalse(gate.perimeter_answers(verbo),
                                 f"{verbo} allarga il perimetro: non può assolverlo")
                self.assertTrue(gate.needs_consent(
                    verbo, globally_gated=True, agent_gated=False,
                    off_profile=False, perimeter_ok=True),
                    f"{verbo} deve chiedere ANCHE con il perimetro soddisfatto")

    def test_web_post_toward_a_whitelisted_host_still_asks(self):
        args = {"url": "https://hooks.example.it/incoming", "body": "x"}
        self.assertTrue(_perimetro("web.post", args, "https://hooks.example.it/"),
                        "l'host È in whitelist: è il perimetro a dirlo")
        self.assertTrue(gate.needs_consent(
            "web.post", globally_gated=True, agent_gated=False,
            off_profile=False, perimeter_ok=True),
            "e nonostante questo la POST si fa approvare")


class TheShortCircuitIsGoneTests(unittest.TestCase):
    """La guardia contro il ritorno del difetto.

    `server.main` non è importabile in ogni ambiente (dipende da `mcp`), e questa
    verifica non deve dipendere da quello: si legge il sorgente come testo, come
    già fa `server/api/test_mention_boundary.py` per le regex ritirate.
    """

    def _src(self) -> str:
        return (Path(__file__).with_name("main.py")).read_text(encoding="utf-8")

    def test_the_two_reasons_no_longer_skip_the_perimeter_check(self):
        """Era: `if _gate.is_gated(name) and not (agent_gates(...) or _off_profile)`
        — cioè il perimetro non veniva nemmeno consultato per due delle tre
        ragioni. È la riga di clodia-platform#254."""
        self.assertNotIn("and not (agent_gates(name, _ag) or _off_profile)",
                         self._src())

    def test_the_dispatch_asks_the_rule_instead_of_rebuilding_it(self):
        """Due copie della stessa condizione divergono: la decisione sta in
        `gate.needs_consent`, e il dispatch la interroga."""
        src = self._src()
        self.assertIn("_gate.needs_consent(", src)
        self.assertIn("_gate.perimeter_answers(", src)


@unittest.skipUnless(_main is not None,
                     f"server.main non importabile: {_MAIN_IMPORT_ERROR}")
class GateEffectReasonTests(unittest.TestCase):
    """router-notebook R20 — L'owner deve leggere l'EFFETTO, non solo il nome del verbo (Davide, 13
    set 2026): «content-creator potrà leggere da storage R», non «chiede di
    usare `agents.grant_scoped`»."""

    def test_grant_scoped_names_the_capability_and_the_scope(self):
        reason = _main._gate_effect_reason("agents.grant_scoped", {
            "agent": "tomato.content-creator",
            "capabilities": ["business-pack/bookkeeping"],
            "scope_kind": "topic", "scope_id": "SEAL-1/tomato-blogging",
            "ttl_minutes": 20,
        })
        self.assertIn("tomato.content-creator", reason)
        self.assertIn("business-pack/bookkeeping", reason)
        self.assertIn("SEAL-1/tomato-blogging", reason)
        self.assertIn("20", reason)
        # Non deve riaprire «chiede di»: il chiamante lo ha già scritto una
        # volta prima di appendere questa reason (v. docstring della funzione).
        self.assertNotIn("chiede di", reason)

    def test_grant_scoped_with_nothing_declared_says_so_instead_of_blank(self):
        reason = _main._gate_effect_reason("agents.grant_scoped",
                                           {"agent": "worker"})
        self.assertIn("nessuna capacità aggiuntiva dichiarata", reason)

    def test_grant_tool_names_agent_and_tool(self):
        reason = _main._gate_effect_reason(
            "agents.grant_tool", {"agent": "sales-rep", "tool": "email.send"})
        self.assertIn("sales-rep", reason)
        self.assertIn("email.send", reason)

    def test_mcp_add_lists_the_servers_from_the_config(self):
        reason = _main._gate_effect_reason("mcp.add", {
            "config": {"mcpServers": {"leads": {}, "sedia": {}}}})
        self.assertIn("leads", reason)
        self.assertIn("sedia", reason)
        self.assertIn("2", reason)

    def test_packs_install_pip_lists_the_packages(self):
        reason = _main._gate_effect_reason(
            "packs.install_pip", {"packages": ["mcp>=1.2", "Pillow>=10.0"]})
        self.assertIn("mcp>=1.2", reason)
        self.assertIn("Pillow>=10.0", reason)

    def test_topic_add_participant_names_agent_and_topic(self):
        reason = _main._gate_effect_reason("topic.add_participant", {
            "tier": "SEAL-1", "name": "tomato-blogging", "agent": "fact-checker"})
        self.assertIn("fact-checker", reason)
        self.assertIn("SEAL-1/tomato-blogging", reason)

    def test_github_push_flags_the_destination_as_outside_the_perimeter(self):
        reason = _main._gate_effect_reason(
            "github.push", {"dir": "/scratch/x", "branch": "feat/y"})
        self.assertIn("feat/y", reason)
        self.assertIn("FUORI dal perimetro", reason)

    def test_unmapped_verb_returns_empty_not_a_crash(self):
        # Un verbo non ancora coperto qui non deve rompere il gate: il
        # chiamante ricade su "chiede di usare `X`" senza continuazione.
        self.assertEqual(_main._gate_effect_reason("verbo.mai.visto", {}), "")

    def test_a_bad_argument_shape_degrades_to_empty_instead_of_raising(self):
        # `capabilities` non è una lista iterabile di stringhe come atteso:
        # la reason mancata non deve mai far fallire il gate stesso.
        reason = _main._gate_effect_reason(
            "agents.grant_scoped", {"agent": "x", "capabilities": 42})
        self.assertEqual(reason, "")


if __name__ == "__main__":
    unittest.main()


from .connectors import first_party_fixture as _first_party


def setUpModule() -> None:
    # The first-party packs, installed as on every instance: since the switch
    # was retired (#526) the tables pinned here are theirs, not the gateway's.
    _first_party.install()


def tearDownModule() -> None:
    _first_party.uninstall()

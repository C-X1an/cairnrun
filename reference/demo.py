"""Actual reference execution, explicitly NOT a Wasm guest demo."""
import html
import json
import tempfile
from pathlib import Path
from .broker import Broker, Denied, ReplyLost


def main():
    output = Path(".local/reference-demo")
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        b = Broker(Path(tmp) / "state.db")
        try:
            b.put_object("inventory", b'{"files":3,"seed":20261208}')
            b.put_object("output", b"", mutable=True)
            b.put_object("canary", b"not authorized")
            b.issue("grant", "demo", {"inventory":{"read"}, "output":{"write"}})
            b.start("demo", "grant", {0:"inventory", 1:"output", 2:"canary"})
            observed = [{"operation":"read", "result":b.call("demo", 0, 0, "read", 0).decode()}]
            try: b.call("demo", 0, 1, "read", 2)
            except Denied as exc: observed.append({"operation":"forbidden object", "result":str(exc)})
            try: b.call("demo", 0, 1, "emit", 1, payload=b"3 files", fault="reply_loss")
            except ReplyLost: observed.append({"operation":"reply loss", "result":"injected after commit"})
            b.transition("demo", "interrupt"); generation = b.transition("demo", "recover")
            observed.append({"operation":"recover identical effect", "result":b.call("demo", generation, 1, "emit", 1, payload=b"3 files").decode()})
            b.revoke("grant")
            try: b.call("demo", generation, 2, "emit", 1, payload=b"bad")
            except Denied as exc: observed.append({"operation":"after revocation", "result":str(exc)})
            bundle = b.snapshot("demo")
            bundle["observations"] = observed
            (output / "transcript.json").write_text(json.dumps(bundle, indent=2) + "\n")
            rows = "".join("<tr><th scope='row'>" + html.escape(r["operation"]) + "</th><td>" + html.escape(r["result"]) + "</td></tr>" for r in observed)
            page = "<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width'><title>CairnRun reference execution</title><main><h1>CairnRun reference execution</h1><p><strong>Reference model only. No WebAssembly was executed. Not sandbox evidence.</strong></p><table><caption>Observed local broker operations</caption><thead><tr><th>Operation</th><th>Observed result</th></tr></thead><tbody>" + rows + "</tbody></table><p>Fixture seed: 20261208. Transaction and recovery semantics only.</p></main></html>"
            (output / "report.html").write_text(page)
            print(json.dumps({"scope":"reference-only", "observed":observed, "report":str(output / "report.html")}))
        finally: b.close()


if __name__ == "__main__": main()

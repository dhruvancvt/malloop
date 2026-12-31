"""PRs 37 and 39 edit the same lines, so a both-sides merge of them needs three hand fixes. Usage: <script> <tree>"""
import re
import subprocess
import sys
from pathlib import Path


def sub(path, old, new):
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, (path, old[:60], text.count(old))
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


root = Path(sys.argv[1]) / "malloop"
head = "def run_sample(duration: int, args: list[str], network: str, dump: bool = False"
full = head + ", export: str | None = None) -> dict:\n"
sub(root / "guest/guest_agent.py", full, "")
sub(root / "guest/guest_agent.py", head + ") -> dict:\n", full)
base = root / "sandbox/base.py"
sub(base, '''            for name in report.get("artifacts", []):
                blob = self._guest("GET", f"/artifact/{name}", timeout=120)
                if blob.ok:
                    (out_dir / Path(name).name).write_bytes(blob.content)
                                                         "dump": dump}, timeout=duration + (480 if dump else 180))
            resp.raise_for_status()
            report = resp.json()
''', "")
sub(base, "timeout=duration + 120)", "timeout=duration + (480 if dump else 180))")

# Merging the test files line by line garbles them. Use PR 39's, whose stand-ins only lack PR 37's new argument.
for name in ("test_agent_loop.py", "test_guest_protocol.py"):
    path = f"tests/{name}"
    subprocess.run(["git", "checkout", "-q", "origin/claude/project-thread-sppcxk", "--", path], cwd=sys.argv[1], check=True)
    file = Path(sys.argv[1]) / path
    text = file.read_text(encoding="utf-8")
    file.write_text(re.sub(r"(def (?:detonate|run_sample|fake_run_sample)\(.*dump=False)\)", r"\1, export=None)", text),
                    encoding="utf-8", newline="\n")

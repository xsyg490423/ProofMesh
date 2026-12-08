"""Serve the installed version of the dependency-free client. Only ship named package resources."""
from functools import lru_cache
from importlib.resources import files
from io import BytesIO
import re
from zipfile import ZIP_DEFLATED, ZipFile

# The CLI loads the Host, worker and planner modules at import time.
MODULES = """__init__ admin admin_view admission attribution benchmark broadcasts capacity
certificates cli client_download client_setup clients dashboard db
demo_task device_auth dispatch_pilot dispatch_replay dispatch_trial toolkit_catalog exploration github_auth github_view
goldbach goldbach_gateway goldbach_host goldbach_kproof_submit goldbach_policy goldbach_sync guard
host_drain host_upgrade http_transport import_gap instances invites local_config mcp_stdio
merger metacognition model_tiers module_registry overlays provider rpc server
redteam service signatures skeleton smoke submissions tile_motion updater
reflector reflector_static verifier verifier_environment verifier_health verifier_modules verifier_pool worker""".split()


@lru_cache(maxsize=1)
def archive():
    output = BytesIO()
    package = files("proofmesh")
    with ZipFile(output, "w", compression=ZIP_DEFLATED) as bundle:
        bundle.writestr("__main__.py", "from proofmesh.client_setup import main\nraise SystemExit(main())\n")
        for name in [*(m + ".py" for m in MODULES), "dashboard.css", "export_signatures.lean"]:
            bundle.writestr("proofmesh/" + name, package.joinpath(name).read_bytes())
    return output.getvalue()


def installer(name, origin):
    # Embed only a URL authority, never a Host header or shell syntax.
    if not re.fullmatch(r"https?://(?:[A-Za-z0-9.-]+|\[[A-Fa-f0-9:]+\])(?::[0-9]+)?", origin):
        raise ValueError("invalid canonical Host origin for installer")
    return files("proofmesh").joinpath("installers", name).read_text(encoding="utf-8").replace("__ORIGIN__", origin)

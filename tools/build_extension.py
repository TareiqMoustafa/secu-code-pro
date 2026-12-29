"""Sync shared rules and package the extension. طارق مصطفى · مازن عمرو"""
import pathlib
import shutil
import zipfile

root = pathlib.Path(__file__).resolve().parent.parent
shutil.copy(root / "utils/rules.json", root / "extension/rules.json")
out = root / "static/downloads/secucode-extension.zip"
out.parent.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for f in sorted((root / "extension").rglob("*")):
        if f.is_file():
            z.write(f, f.relative_to(root))
print(out)

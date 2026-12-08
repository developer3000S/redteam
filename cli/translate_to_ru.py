import os
import shutil
from pathlib import Path
import json
import urllib.parse
import urllib.request

# Configuration
EN_DIR = Path(__file__).parent / "kali-pentest"
RU_DIR = Path(__file__).parent / "kali-pentest-ru"
ZH_DIR = Path(__file__).parent / "kali-pentest-zh"

# Ensure destination exists
RU_DIR.mkdir(parents=True, exist_ok=True)

def translate_text(text: str) -> str:
    """Translate given text to Russian using the public Google Translate endpoint.
    This does not require an API key and works for moderate sizes of text.
    """
    import time, urllib.error
    base_url = "https://translate.googleapis.com/translate_a/single"
    max_chunk = 2000  # characters per request to avoid URL length limits
    import ssl
    context = ssl._create_unverified_context()
    translated_parts = []
    for i in range(0, len(text), max_chunk):
        chunk = text[i:i+max_chunk]
        attempts = 0
        while True:
            attempts += 1
            params = {
                "client": "gtx",
                "sl": "auto",
                "tl": "ru",
                "dt": "t",
                "q": chunk,
            }
            url = f"{base_url}?{urllib.parse.urlencode(params)}"
            try:
                with urllib.request.urlopen(url, context=context) as response:
                    data = response.read().decode("utf-8")
                parsed = json.loads(data)
                translated_segments = [segment[0] for segment in parsed[0] if segment]
                translated_parts.append("".join(translated_segments))
                # slight pause to avoid hitting rate limits aggressively
                time.sleep(0.2)
                break
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempts < 5:
                    # exponential backoff before retry
                    time.sleep(2 ** attempts)
                    continue
                else:
                    translated_parts.append(chunk)
                    break
            except Exception:
                translated_parts.append(chunk)
                break
    return "".join(translated_parts)
    return "".join(translated_parts)

def translate_file(src_path: Path, dst_path: Path) -> None:
    """Read a markdown file, translate its contents, and write the result.
    Args:
        src_path: Path to the source .md file (English).
        dst_path: Destination path for the Russian version.
    """
    with src_path.open("r", encoding="utf-8") as f:
        content = f.read()
    translated = translate_text(content)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    with dst_path.open("w", encoding="utf-8") as f:
        f.write(translated)
    print(f"Translated {src_path} → {dst_path}")

def main():
    # Translate every .md file preserving directory structure.
    for root, _, files in os.walk(EN_DIR):
        for file in files:
            if file.lower().endswith('.md'):
                src_file = Path(root) / file
                rel_path = src_file.relative_to(EN_DIR)
                dst_file = RU_DIR / rel_path
                translate_file(src_file, dst_file)

    # Remove Chinese version directory if it exists.
    if ZH_DIR.exists():
        shutil.rmtree(ZH_DIR)
        print(f"Removed Chinese version directory: {ZH_DIR}")
    else:
        print("Chinese version directory not found; nothing to delete.")

    # Translate the root README.md into Russian and place it in the ru directory.
    src_root = Path(__file__).parent / "README.md"
    dst_root = RU_DIR.parent / "kali-pentest-ru" / "README.md"
    if src_root.exists():
        translate_file(src_root, dst_root)
    else:
        print("Root README.md not found; skipping translation.")

if __name__ == '__main__':
    main()

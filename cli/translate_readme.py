import json, urllib.parse, urllib.request, ssl, time, urllib.error
from pathlib import Path

# Paths
ROOT = Path(__file__).parent
EN_README = ROOT / "README.md"
RU_DIR = ROOT / "kali-pentest-ru"
RU_DIR.mkdir(parents=True, exist_ok=True)
RU_README = RU_DIR / "README.md"

def translate_text(text: str) -> str:
    """Translate English text to Russian using public Google Translate API with chunking and retries."""
    base_url = "https://translate.googleapis.com/translate_a/single"
    max_chunk = 2000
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
                with urllib.request.urlopen(url, context=context, timeout=10) as response:
                    data = response.read().decode("utf-8")
                parsed = json.loads(data)
                translated_segments = [seg[0] for seg in parsed[0] if seg]
                translated_parts.append("".join(translated_segments))
                time.sleep(0.2)
                break
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempts < 5:
                    time.sleep(2 ** attempts)
                    continue
                else:
                    print(f"HTTPError {e.code} on chunk, using original.")
                    translated_parts.append(chunk)
                    break
            except Exception as ex:
                print(f"Error during translation: {ex}, using original.")
                translated_parts.append(chunk)
                break
    return "".join(translated_parts)

if EN_README.exists():
    with EN_README.open("r", encoding="utf-8") as f:
        content = f.read()
    ru_content = translate_text(content)
    with RU_README.open("w", encoding="utf-8") as f:
        f.write(ru_content)
    print(f"Translated README written to {RU_README}")
else:
    print("English README.md not found.")

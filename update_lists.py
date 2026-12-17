"""Download the Tranco top list into data/tranco.csv.

Run it once, and again now and then:  py update_lists.py
"""
import csv
import io
import os
import sys
import zipfile

import requests

URL = "https://tranco-list.eu/top-1m.csv.zip"
KEEP = 100_000
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "tranco.csv")


def main():
    print("Downloading the Tranco list (about 20 MB)...")
    try:
        reply = requests.get(URL, timeout=120)
        reply.raise_for_status()
        with zipfile.ZipFile(io.BytesIO(reply.content)) as archive:
            lines = archive.read(archive.namelist()[0]).decode("utf-8").splitlines()
    except (requests.RequestException, zipfile.BadZipFile, UnicodeDecodeError, IndexError) as error:
        sys.exit(f"Download failed: {error}")

    rows = list(csv.reader(lines[:KEEP]))
    if len(rows) < 1000 or not rows[0][0].isdigit():
        sys.exit("The file did not look right, so nothing was saved.")

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    temp = OUT + ".tmp"
    with open(temp, "w", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerows(rows)
    os.replace(temp, OUT)
    print(f"Saved {len(rows):,} domains to {OUT}")


if __name__ == "__main__":
    main()
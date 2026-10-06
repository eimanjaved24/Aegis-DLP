#!/usr/bin/env python3
"""Download the email-model corpora into a local folder (never the repo).

Standard library only. Downloads exactly the seven files below from the
"Phishing Email Curated Datasets" (Champa et al., Zenodo record 8339691,
licence CC BY 4.0) and verifies each against the MD5 the record publishes.
A file that already exists with the right checksum is skipped.

  training:  CEAS_08.csv (primary), Nazario.csv, SpamAssasin.csv, Enron.csv
  external:  Ling.csv, Nigerian_Fraud.csv, TREC_06.csv  (never trained on)

Usage:  python fetch_email_datasets.py <data_dir>
Then:   dotnet run --project tools/EmailPhishingModelTrainer -c Release -- --data <data_dir> --repo . \
          --version email-lr-YYYY.MM.DD --train CEAS_08,Nazario,SpamAssasin,Enron --external Ling,Nigerian_Fraud,TREC_06
"""
import hashlib
import os
import sys
import urllib.request

RECORD = "https://zenodo.org/api/records/8339691/files/{name}/content"
FILES = {
    "CEAS_08.csv": "1f0d59191eec892a709995d48cd8decb",
    "Nazario.csv": "4022d055bb7cf8602f30f768f652e91e",
    "SpamAssasin.csv": "d921e0b2333bfaa058bd38193e6b3fbd",
    "Enron.csv": "10489e0fdcc8af6fe62135c689367d40",
    "Ling.csv": "eac6399dc0c7ae455aebb64423dadc8b",
    "Nigerian_Fraud.csv": "65fd47ae7cb4ae762e4be42b11905d63",
    "TREC_06.csv": "b840dc9477f86c098a71a0dfd25c928e",
}


def md5(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    data_dir = sys.argv[1]
    os.makedirs(data_dir, exist_ok=True)
    for name, expected in FILES.items():
        path = os.path.join(data_dir, name)
        if os.path.exists(path) and md5(path) == expected:
            print(f"skip {name} (present, checksum ok)")
            continue
        tmp = path + ".tmp"
        req = urllib.request.Request(RECORD.format(name=name), headers={"User-Agent": "Aegis-DLP-email-model-trainer/1"})
        with urllib.request.urlopen(req, timeout=1800) as r, open(tmp, "wb") as f:
            while True:
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                f.write(chunk)
        actual = md5(tmp)
        if actual != expected:
            os.remove(tmp)
            raise SystemExit(f"{name}: checksum mismatch (got {actual}, expected {expected}) -- not used")
        os.replace(tmp, path)
        print(f"wrote {name} ({os.path.getsize(path)} bytes, md5 ok)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

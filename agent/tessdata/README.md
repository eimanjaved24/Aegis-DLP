# tessdata

This folder must contain `eng.traineddata`, Tesseract's trained model for
English text recognition, before the agent's screen intelligence worker
(OCR + PII detection) can run.

It is not committed to the repository, it is a ~15 MB binary file and
doesn't belong in source control.

## How to get it

Download `eng.traineddata` from the official Tesseract trained data
repository:

https://github.com/tesseract-ocr/tessdata/raw/main/eng.traineddata

Place the downloaded file directly in this folder, so the path is:

```
agent/tessdata/eng.traineddata
```

The `.csproj` is already set up to copy it next to the built executable
automatically, the same way `appsettings.json` is copied. If this file is
missing, the agent still runs, but logs a warning on the first scan cycle
and screen intelligence stays disabled until it's added.

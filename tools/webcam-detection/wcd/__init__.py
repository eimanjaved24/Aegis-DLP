"""Offline tooling for the Aegis-DLP webcam phone/camera detector.

Runs on a developer machine only (dataset prep, fine-tune, ONNX export,
benchmark). Nothing here ships to endpoints; the agent only receives the
exported .onnx file plus its pinned hash.
"""

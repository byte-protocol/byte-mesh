"""Run samples through a speech codec with ffmpeg (offline, files only): what a voice call does to the modem signal."""
import os
import subprocess
import tempfile

import numpy as np

CODECS = {
    "amrnb_12k2": ("libopencore_amrnb", ["-b:a", "12200"], "amr", 8000),
    "amrnb_7k4": ("libopencore_amrnb", ["-b:a", "7400"], "amr", 8000),
    "amrnb_4k75": ("libopencore_amrnb", ["-b:a", "4750"], "amr", 8000),
    "gsm_fr": ("libgsm", [], "gsm", 8000),
    "amrwb_12k65": ("libvo_amrwbenc", ["-b:a", "12650"], "amr", 16000),
    "amrwb_23k85": ("libvo_amrwbenc", ["-b:a", "23850"], "amr", 16000),
    "opus_nb_24k": ("libopus", ["-b:a", "24000", "-application", "voip"], "opus", 8000),
    "opus_nb_32k": ("libopus", ["-b:a", "32000", "-application", "audio"], "opus", 8000),
    "opus_nb_64k": ("libopus", ["-b:a", "64000", "-application", "audio"], "opus", 8000),
}


def through(x, name, fs=8000):
    enc, extra, ext, rate = CODECS[name]
    with tempfile.TemporaryDirectory() as d:
        raw, c, back = (os.path.join(d, n) for n in ("in.f32", "c." + ext, "out.f32"))
        np.asarray(x, np.float32).tofile(raw)
        base = ["ffmpeg", "-v", "error", "-y"]
        subprocess.run(base + ["-f", "f32le", "-ar", str(fs), "-ac", "1", "-i", raw, "-ar", str(rate), "-c:a", enc] + extra + [c], check=True)
        subprocess.run(base + ["-i", c, "-ar", str(fs), "-ac", "1", "-f", "f32le", back], check=True)
        return np.fromfile(back, np.float32)

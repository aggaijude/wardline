"""LightGBM PE classifier (EMBER-style features). One weak signal among several:
on its own it never makes a file a threat.

The model is stored in LightGBM's plain-text format (no pickle, so loading it
cannot execute code) and is loaded on a background thread so the app starts
instantly.
"""

from __future__ import annotations

import os
import threading

# Imported here, on the main thread, on purpose: importing lightgbm (which
# pulls in numpy/scipy/sklearn) from a background thread can deadlock with
# imports happening on other threads.
import lightgbm as lgb

from core import paths


class MLModel:
    def __init__(self, log=print) -> None:
        self._booster = None
        self._lock = threading.Lock()
        self.error = ""
        self.loading = True
        self._log = log
        threading.Thread(target=self._load, name="ml-load", daemon=True).start()

    def _load(self) -> None:
        try:
            if not os.path.isfile(paths.ML_MODEL):
                self.error = "Model file missing"
                return
            # Read it ourselves and normalise line endings: a CRLF copy (e.g. from a
            # git checkout on Windows) makes LightGBM's parser fail hard.
            with open(paths.ML_MODEL, "r", encoding="utf-8", newline="") as f:
                text = f.read().replace("\r\n", "\n")
            if not text.startswith("tree") or "\nend of trees" not in text:
                self.error = "Model file is damaged"
                return
            booster = lgb.Booster(model_str=text)
            if booster.num_feature() != 30:
                self.error = f"Model expects {booster.num_feature()} features, extractor gives 30"
                return
            self._booster = booster
        except Exception as e:  # noqa: BLE001
            self.error = f"Could not load model: {e}"
        finally:
            self.loading = False
            self._log(f"ml: {'ready' if self._booster else self.error}")

    @property
    def available(self) -> bool:
        return self._booster is not None

    def score(self, ember: list[float] | None) -> float | None:
        if self._booster is None or not ember:
            return None
        try:
            with self._lock:
                p = self._booster.predict([ember])
            return float(max(0.0, min(1.0, p[0])))
        except Exception:
            return None

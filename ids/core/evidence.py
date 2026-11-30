"""Evidence: one observation about one message, produced by any layer."""

from __future__ import annotations

from dataclasses import dataclass

# Weight 1.0 = sufficient on its own to raise an alert; 0.5 = needs corroboration.
STRONG, WEAK = 1.0, 0.5


@dataclass
class Evidence:
    kind: str
    weight: float
    detail: str
    layer: str = "plausibility"   # crypto | plausibility | ml

    def to_dict(self) -> dict:
        return {"kind": self.kind, "weight": round(self.weight, 3),
                "detail": self.detail, "layer": self.layer}

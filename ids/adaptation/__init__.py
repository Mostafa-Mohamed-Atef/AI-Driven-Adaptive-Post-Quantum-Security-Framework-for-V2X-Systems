"""
Safe adaptation of the ML layer (L2) while the IDS runs.

* `reference.py`  — what benign traffic looked like when the model was deployed:
                    the benign score quantile and per-feature histograms.
* `manager.py`    — drift monitor (PSI against the reference) and a bounded,
                    rate-limited, freezable threshold controller.
* `shadow.py`     — a candidate model scored on live traffic without acting,
                    promoted only through a gate, with rollback.

Safety rules (see manager.py): adaptation only ever moves the ML threshold
inside fixed bounds around the trained one, a step at a time; it learns only
from vehicles with no corroborating evidence against them, with each vehicle's
influence capped; it freezes while many vehicles are under corroborated alerts
(an attack is going on); every change is logged; reset/rollback restore the
deployed state. It never changes the physics checks, the fusion rules or the
MA's revocation policy.
"""

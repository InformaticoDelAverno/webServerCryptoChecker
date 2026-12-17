"""The detections shipped with the tool.

These are loaded the same way a third-party plugin is -- one file, discovered by
the loader -- so they are also worked examples of how to write one.
"""

#: The finding ids the built-in plugins raise, for ``--explain`` (kept beside them, and
#: checked against their ``ID`` constants by the tests).
BUILTIN_IDS = (
    "CAA-ISSUER-NOT-AUTHORISED",
    "CLIENT-SIMULATION",
    "shared-certificate",
)

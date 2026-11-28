"""rcr - Roblox Client Reconstructor.

A local, source-guided reconstruction pipeline. It splits a shipped client
binary into functions, recovers the evidence the compiler left behind (RTTI throat
class names, __FILE__/__LINE__ assert anchors, string literals, call graph), and aligns
each binary function to the function in a reference source tree that most likely
produced it.

Everything the agent touches is the *residual*: functions no reference source
candidate explains, or candidates that have drifted since the target build.

The reference trees are never copied or modified; they are referenced by path.
"""

__version__ = "0.1.0"

ROOT_NAME = "rcr"

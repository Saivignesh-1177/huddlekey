"""JSON from outside: the same refusal, a ValueError, for every input that cannot be used.

json.loads raises RecursionError on deep nesting, which no caller expects, and a document just under
that point breaks the next function that walks it. So depth is checked here, once.
"""

import json

MAX_DEPTH = 64


def loads(raw):
    try:
        doc = json.loads(raw)
    except RecursionError:
        raise ValueError("JSON is nested too deeply") from None
    level = [doc]
    for _ in range(MAX_DEPTH + 1):
        level = [v for x in level if isinstance(x, (dict, list))
                 for v in (x.values() if isinstance(x, dict) else x)]
        if not level:
            return doc
    raise ValueError(f"JSON is nested more than {MAX_DEPTH} levels deep")

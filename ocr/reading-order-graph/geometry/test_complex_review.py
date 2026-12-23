"""Real dense sidebar page is not silently treated as a correct order."""
import sys
from pathlib import Path
import reading_order as r

if __name__=="__main__":
    source=Path(sys.argv[1]).read_bytes()
    assert r.digest(source)=="d5fe81bed08ec4f764ce416d31cc95e128297c72b2e5f16c899d2ae01eeb6b2c"
    result=r.parse_pdf(source,3,"auto")
    # CBO page 3 has dense untyped callouts. Until the semantic/region layer is
    # implemented, refusal is expected and does not count as accuracy.
    assert result["status"]=="needs_review" and result["nodes"]==[] and result["edges"]==[],result["status"]
    print(f"CBO complex sidebar page: review required ({result['reason']}); no asserted order.")

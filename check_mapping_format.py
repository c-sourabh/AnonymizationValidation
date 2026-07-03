import sys
sys.stdout.reconfigure(encoding="utf-8")
from validate_anonymization import get_connection
import validate_anonymization_api as cfg

conn = get_connection(cfg.DB_SERVER, cfg.DB_DATABASE, cfg.DB_USER, cfg.DB_PASSWORD, cfg.DB_DRIVER)
cur = conn.cursor()

samples = ["Na Yin （尹娜）", "Xiaoyan Zhang （张小艳）", "Zhen Huang （黄真）"]

for s in samples:
    print("="*70)
    print("ORIGINAL NameEN:", repr(s))
    cur.execute("SELECT originalvalue, anonymizedvalue FROM obi.mapping_xref WHERE originalvalue = ?", s)
    exact = cur.fetchall()
    print("  exact match:", [(r[0], r[1]) for r in exact])
    eng = s.split("（")[0].strip()
    cur.execute("SELECT originalvalue, anonymizedvalue FROM obi.mapping_xref WHERE originalvalue = ?", eng)
    engm = cur.fetchall()
    print(f"  english-only {eng!r}:", [(r[0], r[1]) for r in engm])
    cur.execute("SELECT TOP 3 originalvalue, anonymizedvalue FROM obi.mapping_xref WHERE originalvalue LIKE ?", "%"+eng+"%")
    like = cur.fetchall()
    print("  LIKE %eng% (top3):", [(r[0], r[1]) for r in like])

cur.close(); conn.close()

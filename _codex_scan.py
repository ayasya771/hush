
import sqlite3, os, glob
for db in glob.glob(r'C:\Users\Ayasya\.codex\*.sqlite'):
    try:
        con = sqlite3.connect('file:' + db + '?mode=ro', uri=True)
        cur = con.cursor()
        tabs = [r[0] for r in cur.execute("select name from sqlite_master where type='table'")]
        print('DB', os.path.basename(db), 'tables:', tabs[:15])
        for t in tabs:
            try:
                cols = [c[1] for c in cur.execute(f'PRAGMA table_info({t})')]
                textcols = [c for c in cols if any(k in c.lower() for k in ('text','content','message','body','title','summary'))]
                if not textcols: continue
                for tc in textcols:
                    try:
                        rows = cur.execute(f"select {tc} from {t} where {tc} like '%suggestion%' or {tc} like '%issues%' order by rowid desc limit 5").fetchall()
                        for r in rows:
                            print(' ', t, tc, str(r[0])[:300].replace(chr(10),' '))
                    except Exception: pass
            except Exception: pass
        con.close()
    except Exception as e:
        print('ERR', db, e)

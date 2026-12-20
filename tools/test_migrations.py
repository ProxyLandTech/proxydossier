# Schema check for migrations 0001/0002 on plain SQLite (>= 3.44). Usage: python3 -I tools/test_migrations.py crates/proxydossier-core/migrations
import sqlite3, sys, pathlib

mig = pathlib.Path(sys.argv[1])
db2 = sqlite3.connect(":memory:", isolation_level=None)
for p in ["PRAGMA foreign_keys=ON", "PRAGMA trusted_schema=OFF", "PRAGMA secure_delete=ON"]:
    db2.execute(p)
for f in ["0001_init.sql", "0002_search.sql"]:
    db2.executescript("BEGIN;\n" + (mig / f).read_text() + "\nCOMMIT;")
db = db2
ok = 0
def check(name, cond):
    global ok
    if not cond:
        print("FAIL:", name); sys.exit(1)
    ok += 1

def expect_err(name, sql, args=(), needle=None):
    try:
        db.execute(sql, args)
    except sqlite3.Error as e:
        if needle and needle not in str(e):
            print("FAIL (wrong error):", name, e); sys.exit(1)
        check(name, True); return
    print("FAIL (no error):", name); sys.exit(1)

U = lambda n: f"0193{n:04d}-0000-7000-8000-000000000000"
T = 1765700000000
q = lambda s, a=(): db.execute(s, a).fetchall()

# --- entity + person_details + FTS
db.execute("INSERT INTO entities(uuid,kind,display_name,sort_key,summary,created_at,updated_at) VALUES (?,?,?,?,?,?,?)",
           (U(1), 'person', 'Jane Q. Example', 'jane q. example', 'Vendor onboarding contact', T, T))
check("fts entity row after insert", q("SELECT count(*) FROM search_fts WHERE search_fts MATCH '\"vendor\"'")[0][0] == 1)
db.execute("INSERT INTO person_details(entity_id,given_name,family_name,birth_date) VALUES (1,'Jane','Quinnsworth','1984-06')")
check("fts picks up person name", q("SELECT entity_id FROM search_fts WHERE search_fts MATCH '\"quinnsworth\"'") == [(1,)])
check("fts single entity row", q("SELECT count(*) FROM search_fts WHERE rowid = (1<<3)|1")[0][0] == 1)
check("prefix query", len(q("SELECT 1 FROM search_fts WHERE search_fts MATCH 'quin*'")) == 1)

# kind checks
db.execute("INSERT INTO entities(uuid,kind,display_name,sort_key,created_at,updated_at) VALUES (?,?,?,?,?,?)",
           (U(2), 'organization', 'Example Corp', 'example corp', T, T))
expect_err("person_details on org rejected", "INSERT INTO person_details(entity_id,given_name) VALUES (2,'x')", needle="kind person")
expect_err("kind immutable", "UPDATE entities SET kind='person' WHERE id=2", needle="immutable")
expect_err("bad kind", "INSERT INTO entities(uuid,kind,display_name,sort_key,created_at,updated_at) VALUES (?,?,?,?,?,?)",
           (U(3), 'vehicle', 'x', 'x', T, T))
expect_err("bad partial date", "UPDATE person_details SET death_date='06/1984' WHERE entity_id=1")

# --- aliases + trigram
db.execute("INSERT INTO aliases(entity_id,kind,value,norm_value,platform,created_at) VALUES (1,'handle','jqexample','jqexample','github',?)", (T,))
check("trigram substring", q("SELECT entity_id FROM search_trgm WHERE search_trgm MATCH '\"qexa\"'") == [(1,)])

# --- custom fields (searchable gate)
db.execute("INSERT INTO custom_fields(entity_id,field_key,value,norm_value,label,created_at,updated_at) VALUES (1,'email','jane@example.org','jane@example.org','work',?,?)", (T, T))
check("field in trigram", len(q("SELECT 1 FROM search_trgm WHERE search_trgm MATCH '\"example.org\"'")) == 1)
db.execute("INSERT INTO field_defs(key,label,value_type,searchable) VALUES ('secret_note','Hidden','text',0)")
db.execute("INSERT INTO custom_fields(entity_id,field_key,value,norm_value,created_at,updated_at) VALUES (1,'secret_note','zzhiddenzz','zzhiddenzz',?,?)", (T, T))
check("non-searchable field not indexed", q("SELECT count(*) FROM search_fts WHERE search_fts MATCH '\"zzhiddenzz\"'")[0][0] == 0)
expect_err("unknown field key", "INSERT INTO custom_fields(entity_id,field_key,value,norm_value,created_at,updated_at) VALUES (1,'nope','v','v',1,1)")

# --- notes
db.execute("INSERT INTO notes(uuid,entity_id,title,body_md,created_at,updated_at) VALUES (?,1,'Intake','Prefers email over phone',?,?)", (U(10), T, T))
check("note indexed", len(q("SELECT 1 FROM search_fts WHERE search_fts MATCH '\"prefers\"'")) == 1)
db.execute("UPDATE notes SET deleted_at=? WHERE id=1", (T,))
check("soft-deleted note removed", len(q("SELECT 1 FROM search_fts WHERE search_fts MATCH '\"prefers\"'")) == 0)

# --- edges
db.execute("INSERT INTO edges(uuid,from_entity_id,to_entity_id,edge_type,created_at,updated_at) VALUES (?,1,2,'employed_by',?,?)", (U(20), T, T))
expect_err("self edge", "INSERT INTO edges(uuid,from_entity_id,to_entity_id,edge_type,created_at,updated_at) VALUES (?,1,1,'friend',1,1)", (U(21),))
expect_err("unknown edge type", "INSERT INTO edges(uuid,from_entity_id,to_entity_id,edge_type,created_at,updated_at) VALUES (?,1,2,'nemesis',1,1)", (U(22),))
check("edge_types inverses resolve", q("SELECT count(*) FROM edge_types a LEFT JOIN edge_types b ON b.key=a.inverse_key WHERE a.inverse_key IS NOT NULL AND b.key IS NULL")[0][0] == 0)
check("fk check clean", q("PRAGMA foreign_key_check") == [])

# --- provenance (Admiralty)
db.execute("INSERT INTO sources(uuid,kind,title,reliability,created_at) VALUES (?,'document','Intake form','B',?)", (U(30), T))
db.execute("INSERT INTO citations(source_id,entity_id,entity_field,credibility,created_at) VALUES (1,1,'birth_date','probable',?)", (T,))
db.execute("INSERT INTO citations(source_id,alias_id,credibility,created_at) VALUES (1,1,'improbable',?)", (T,))
check("default credibility", (db.execute("INSERT INTO citations(source_id,note_id,created_at) VALUES (1,1,?) RETURNING credibility", (T,)).fetchone()[0]) == 'cannot_judge')
expect_err("old 'unknown' level rejected", "INSERT INTO citations(source_id,edge_id,credibility,created_at) VALUES (1,1,'unknown',1)")
expect_err("citation needs exactly one target", "INSERT INTO citations(source_id,entity_id,entity_field,alias_id,created_at) VALUES (1,1,'summary',1,1)")
expect_err("entity_field required with entity", "INSERT INTO citations(source_id,entity_id,created_at) VALUES (1,1,1)")
expect_err("cited source cannot be deleted", "DELETE FROM sources WHERE id=1", needle="FOREIGN KEY")
expect_err("reliability G rejected", "INSERT INTO sources(uuid,kind,title,reliability,created_at) VALUES (?,'url','x','G',1)", (U(31),))

# --- audit: append-only + redaction-only (Q4)
db.execute("INSERT INTO change_sets(uuid,origin,plan_sha256,summary,confirmed_at) VALUES (?,'cli',?, '1 person',?)", (U(40), 'a'*64, T))
db.execute("INSERT INTO change_log(change_set_id,op,entity,entity_ref,after_json) VALUES (1,'insert','entities',?, '{\"display_name\":\"Jane\"}')", (U(1),))
expect_err("change_sets no update", "UPDATE change_sets SET summary='x'", needle="append-only")
expect_err("change_sets no delete", "DELETE FROM change_sets", needle="append-only")
expect_err("change_log no delete", "DELETE FROM change_log", needle="append-only")
expect_err("change_log no edit", "UPDATE change_log SET after_json='{}' WHERE id=1", needle="redacted")
expect_err("redaction must set redacted_at", "UPDATE change_log SET after_json=NULL WHERE id=1", needle="redacted")
db.execute("UPDATE change_log SET before_json=NULL, after_json=NULL, redacted_at=? WHERE id=1", (T,))
check("redaction allowed", q("SELECT after_json, redacted_at FROM change_log WHERE id=1") == [(None, T)])
expect_err("re-redaction blocked", "UPDATE change_log SET redacted_at=? WHERE id=1", (T+1,), needle="redacted")
db.execute("INSERT INTO change_sets(uuid,origin,action,plan_sha256,summary,confirmed_at) VALUES (?,'cli','purge',?, 'purge 1 entity',?)", (U(41), 'b'*64, T))
db.execute("INSERT INTO change_log(change_set_id,op,entity,entity_ref) VALUES (2,'purge','entities',?)", (U(1),))
expect_err("purge tombstone carries no values", "INSERT INTO change_log(change_set_id,op,entity,entity_ref,before_json) VALUES (2,'purge','entities',?, '{}')", (U(1),))

# --- hard delete (purge) cascades + FTS cleanup
db.execute("DELETE FROM citations WHERE source_id=1")
db.execute("DELETE FROM entities WHERE id=1")
for t in ["person_details", "aliases", "custom_fields", "notes", "edges"]:
    check(f"cascade {t}", q(f"SELECT count(*) FROM {t} WHERE {'entity_id' if t!='edges' else 'from_entity_id'}=1")[0][0] == 0)
check("fts emptied for entity", q("SELECT count(*) FROM search_fts WHERE entity_id=1")[0][0] == 0)
check("trgm emptied for entity", q("SELECT count(*) FROM search_trgm WHERE entity_id=1")[0][0] == 0)
check("fts integrity", q("INSERT INTO search_fts(search_fts) VALUES('integrity-check')") == [])
check("trgm integrity", q("INSERT INTO search_trgm(search_trgm) VALUES('integrity-check')") == [])
check("integrity_check", q("PRAGMA integrity_check") == [('ok',)])
print(f"ALL {ok} CHECKS PASSED · sqlite {sqlite3.sqlite_version}")

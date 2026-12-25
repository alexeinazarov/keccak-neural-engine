"""Materialize a queryable SQLite database from immutable JSON/CSV evidence."""
import argparse
import csv
import json
import sqlite3
from pathlib import Path


def build(directory):
    db = directory / 'native-telemetry.sqlite'
    if db.exists(): raise FileExistsError(db)
    with sqlite3.connect(db) as con:
        con.executescript('''CREATE TABLE evidence(file TEXT PRIMARY KEY, json TEXT NOT NULL);
        CREATE TABLE predictions(batch INTEGER, variant TEXT, policy TEXT, path TEXT, path_order INTEGER, trial INTEGER, ordering INTEGER, wall_ns INTEGER, process_cpu_ns INTEGER, peak_rss_bytes INTEGER, current_rss_bytes INTEGER, PRIMARY KEY(batch,variant,policy,path,trial));
        CREATE TABLE compute_plan(batch INTEGER, variant TEXT, policy TEXT, ordinal INTEGER, operator TEXT, outputs TEXT, preferred TEXT, supported TEXT, relative_weight REAL, PRIMARY KEY(batch,variant,policy,ordinal));''')
        for p in sorted(directory.glob('*.json')):
            text = p.read_text(); data = json.loads(text)
            con.execute('INSERT INTO evidence VALUES (?,?)', (p.name,text))
            if p.name.startswith('plan-b'):
                batch,variant,mode = p.stem.removeprefix('plan-b').split('-',2)
                con.executemany('INSERT INTO compute_plan VALUES (?,?,?,?,?,?,?,?,?)', [(int(batch),variant,mode,r['ordinal'],r['operator'],json.dumps(r['outputs']),json.dumps(r['preferred']),json.dumps(r['supported']),r['estimated_relative_weight']) for r in data])
        samples = directory/'native-samples.csv'
        if samples.exists():
            with samples.open(newline='') as f:
                con.executemany('INSERT INTO predictions VALUES (?,?,?,?,?,?,?,?,?,?,?)', [(int(r['batch']),r['variant'],r['policy'],r['path'],int(r['path_order']),int(r['trial']),int(r['order']),int(r['wall_ns']),int(r['process_cpu_ns']),int(r['process_lifetime_peak_rss_bytes']),int(r['process_current_rss_bytes'])) for r in csv.DictReader(f)])
        con.execute('PRAGMA user_version=1')
    print('Created SQLite evidence database:',db.name)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('directory',type=Path);a=p.parse_args();build(a.directory)

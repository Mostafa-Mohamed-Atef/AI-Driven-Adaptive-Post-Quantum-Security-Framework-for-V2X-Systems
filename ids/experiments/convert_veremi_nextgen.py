"""
Convert the VeReMi NextGen "InTAS_highway_2" scenario (Train part) to the flat
CSV every IDS experiment reads (dataset/veremi_ng_train.csv).

Expected layout (the raw release is not in git; see ids/GUIDE.md):
    dataset/InTAS_highway_2/InTAS_highway_2/Train/InTAS_highway_2/highway_2/*.json   benign baseline
    dataset/InTAS_highway_2/InTAS_highway_2_<attack>.zip                              one per attack

One row per logged reception: sender position (m), speed (m/s), heading
(compass degrees), acceleration, latency (rcvTime - sendTime, s), the
sender's claimed noise values, sender id, rcvTime (ns), scenario file name
(attack_type) and the per-message attacker flag (label). Reads directly from
the nested zips, no extraction needed.

    python -m ids.experiments.convert_veremi_nextgen          # build the CSV
    python -m ids.experiments.convert_veremi_nextgen --info   # stats only
    python -m ids.experiments.convert_veremi_nextgen --baseline Validation    # benign traffic of another partition only

The Validation partition is the same road later in time, with other vehicles: the
source of the separate-traffic road map (train.py --map-source separate).
"""

import json, glob, os, csv, math, zipfile, io, argparse, sys

BASE    = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'dataset')
HW2_DIR = os.path.join(BASE, 'InTAS_highway_2')

ATTACK_ZIPS = [
    'InTAS_highway_2_constantPositionOffset.zip',
    'InTAS_highway_2_randomPositionOffset.zip',
    'InTAS_highway_2_positionMirroring.zip',
    'InTAS_highway_2_constantSpeedOffset.zip',
    'InTAS_highway_2_randomSpeedOffset.zip',
    'InTAS_highway_2_zeroSpeedReport.zip',
    'InTAS_highway_2_suddenConstantSpeed.zip',
    'InTAS_highway_2_reversedHeading.zip',
    'InTAS_highway_2_feignedBraking.zip',
    'InTAS_highway_2_accelerationMultiplication.zip',
    'InTAS_highway_2_timeDelayAttack.zip',
    'InTAS_highway_2_dosAttack.zip',
    'InTAS_highway_2_trafficCongestionSybil.zip',
    'InTAS_highway_2_suddenStop.zip',
    'InTAS_highway_2_dataReplay.zip',
]

FIELDNAMES = ['pos_x', 'pos_y', 'spd', 'hed', 'acl',
              'inter_msg_gap', 'pos_noise_mag', 'spd_noise', 'hed_noise', 'acl_noise',
              'sender_id', 'rcvTime', 'attack_type', 'label']


def parse_vec(s):
    if isinstance(s, list):
        return [float(v) for v in s]
    return [float(v) for v in str(s).split(',')]


def extract_features(msg, attack_type='normal'):
    s = msg['sender']
    pos   = parse_vec(s['pos'])
    pnois = parse_vec(s['pos_noise'])
    spd   = float(s['spd'])
    hed   = float(s['hed'])
    acl   = float(s['acl'])
    spd_n = float(s['spd_noise'])
    hed_n = float(s['hed_noise'])
    acl_n = float(s.get('acl_noise', 0))
    gap   = max((int(msg['rcvTime']) - int(msg['sendTime'])) / 1e9, 0.0)
    return {
        'pos_x':         pos[0],
        'pos_y':         pos[1],
        'spd':           spd,
        'hed':           hed,
        'acl':           acl,
        'inter_msg_gap': gap,
        'pos_noise_mag': math.sqrt(pnois[0]**2 + pnois[1]**2),
        'spd_noise':     abs(spd_n),
        'hed_noise':     abs(hed_n),
        'acl_noise':     abs(acl_n),
        'sender_id':     msg['sender_id'],
        'rcvTime':       msg['rcvTime'],
        'attack_type':   attack_type,
        'label':         int(msg.get('attacker', 0)),
    }


def iter_baseline_msgs():
    """Yield messages from the unzipped baseline (label always 0)."""
    folder = os.path.join(HW2_DIR, 'InTAS_highway_2', 'Train',
                          'InTAS_highway_2', 'highway_2')
    for fp in sorted(glob.glob(os.path.join(folder, '*.json'))):
        for msg in json.load(open(fp, encoding='utf-8')):
            msg['attacker'] = 0
            yield msg, 'normal'


def iter_attack_msgs(zip_name):
    """Yield messages from a nested attack zip. Uses attacker field for label."""
    attack_type = zip_name.replace('InTAS_highway_2_', '').replace('.zip', '')
    zip_path = os.path.join(HW2_DIR, zip_name)
    outer = zipfile.ZipFile(zip_path)
    inner_name = next(n for n in outer.namelist() if 'Train' in n and n.endswith('.zip'))
    inner = zipfile.ZipFile(io.BytesIO(outer.read(inner_name)))
    for name in sorted(inner.namelist()):
        if not name.endswith('.json'):
            continue
        try:
            msgs = json.loads(inner.read(name))
        except Exception:
            continue
        for msg in msgs:
            yield msg, attack_type


def convert_baseline(partition, out_path):
    """Benign baseline of one partition (Validation or Test), read from its zip."""
    z = zipfile.ZipFile(os.path.join(HW2_DIR, 'InTAS_highway_2', partition, 'InTAS_highway_2.zip'))
    n = 0
    with open(out_path, 'w', newline='', encoding='utf-8') as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDNAMES)
        writer.writeheader()
        for name in sorted(z.namelist()):
            if name.endswith('.json'):
                for msg in json.loads(z.read(name)):
                    msg['attacker'] = 0
                    writer.writerow(extract_features(msg))
                    n += 1
    print(f'{partition}: {n:,} benign receptions -> {out_path}')


def convert(out_path, info_only=False):
    stats = {}
    writer = None
    out_f  = None

    if not info_only:
        out_f  = open(out_path, 'w', newline='', encoding='utf-8')
        writer = csv.DictWriter(out_f, fieldnames=FIELDNAMES)
        writer.writeheader()

    def process(gen, tag):
        n, a = 0, 0
        for msg, atype in gen:
            row = extract_features(msg, atype)
            if not info_only:
                writer.writerow(row)
            if row['label'] == 0: n += 1
            else:                 a += 1
        stats[tag] = (n, a)
        print(f'  {tag:<40} normal={n:>7,}  attack={a:>7,}')

    print('Processing baseline (normal traffic)...')
    process(iter_baseline_msgs(), 'normal_baseline')

    for zname in ATTACK_ZIPS:
        zpath = os.path.join(HW2_DIR, zname)
        if not os.path.exists(zpath):
            print(f'  SKIP (not found): {zname}')
            continue
        tag = zname.replace('InTAS_highway_2_','').replace('.zip','')
        process(iter_attack_msgs(zname), tag)

    if out_f:
        out_f.close()

    total_n = sum(v[0] for v in stats.values())
    total_a = sum(v[1] for v in stats.values())
    total   = total_n + total_a
    print()
    print(f'Total: {total:,} messages  |  normal={total_n:,} ({100*total_n/total:.1f}%)  attack={total_a:,} ({100*total_a/total:.1f}%)')
    if not info_only:
        size_mb = os.path.getsize(out_path) / 1e6
        print(f'Output: {out_path}  ({size_mb:.1f} MB)')
    return stats


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--info',    action='store_true', help='Print stats only, no CSV')
    parser.add_argument('--baseline', choices=['Validation', 'Test'],
                        help='write only the benign traffic of this partition')
    parser.add_argument('--out',     default=None)
    args = parser.parse_args()
    if args.out is None:
        name = f'veremi_ng_{args.baseline.lower()}_normal.csv' if args.baseline else 'veremi_ng_train.csv'
        args.out = os.path.join(BASE, name)

    if args.baseline:
        convert_baseline(args.baseline, args.out)
    elif args.info:
        print('=== Dataset stats (no CSV written) ===')
        convert(None, info_only=True)
    else:
        print(f'=== Building {args.out} ===')
        convert(args.out)

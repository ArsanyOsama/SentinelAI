"""Scan the reviewed UNSW source and freeze a Task 3 partition."""
import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(Path(__file__).resolve().parent), str(ROOT / 'task2'),
                str(ROOT / 'task1_playbook_v2'), str(ROOT / 'task1')]
import task1_tools as audit
import task2_tools as features

SEED = 42
MIN_TRAIN = 1_000_000
GROUP = 'flow_proxy'
OFFSET = '__row_offset'
TARGET = 'Label'


def scan(source, output):
    """Apply the Task 1 rules in batches and persist Task 2 inputs and lineage."""
    digest = audit.sha256(source)
    if digest != audit.EXPECTED_HASH:
        raise ValueError('The CSV differs from the reviewed Task 1 source.')
    path = output / 'eligible_inputs.parquet'
    pending = path.with_suffix('.pending')
    writer = None
    observed = accepted = rejected = attacks = 0
    try:
        for batch in audit.read_chunks(source, chunksize=50_000):
            batch[OFFSET] = np.arange(observed, observed + len(batch), dtype='int64')
            observed += len(batch)
            clean, quarantine, *_ = audit.prepare(batch)
            x = features.input_frame(clean)
            x[TARGET] = clean[TARGET].to_numpy()
            x[OFFSET] = clean[OFFSET].to_numpy()
            x[GROUP] = features.flow_groups(clean)
            arrow = pa.Table.from_pandas(x, preserve_index=False)
            if writer is None:
                writer = pq.ParquetWriter(pending, arrow.schema)
            writer.write_table(arrow)
            accepted += len(clean)
            rejected += len(quarantine)
            attacks += int(clean[TARGET].sum())
            if observed % 250_000 == 0:
                print(f'Scanned {observed:,}; eligible {accepted:,}', flush=True)
    finally:
        if writer is not None:
            writer.close()
    if observed != audit.EXPECTED_ROWS or accepted + rejected != observed:
        raise ValueError('Unexpected source count.')
    pending.replace(path)
    return path, {'raw_sha256': digest, 'raw_rows': observed, 'eligible_rows': accepted,
                  'quarantined_rows': rejected, 'eligible_attacks': attacks}


def reserve_partitions(path, task1_input, output, source_report):
    """Keep whole bidirectional proxy groups together and freeze CV membership."""
    rows = pd.read_parquet(path, columns=[OFFSET, TARGET, GROUP])
    exposed = pd.read_parquet(task1_input, columns=[OFFSET, '__file_sha256'])
    if len(exposed) != 100_000 or not exposed['__file_sha256'].eq(audit.EXPECTED_HASH).all():
        raise ValueError('Expected the original Task 1 sample and its matching source hash.')
    if not exposed[OFFSET].is_unique or not rows[OFFSET].is_unique:
        raise ValueError('Source offsets must be unique within each input.')

    exposed_rows = rows[OFFSET].isin(exposed[OFFSET])
    if int(exposed_rows.sum()) != len(exposed):
        raise ValueError('Some Task 1 offsets are missing after the full-source eligibility check.')
    exposed_groups = rows.loc[exposed_rows, GROUP].unique()
    candidate_groups = np.setdiff1d(rows[GROUP].unique(), exposed_groups)
    rng = np.random.default_rng(SEED)
    # Shuffle groups once, then take whole groups until reaching the target.
    shuffled = rng.permutation(candidate_groups)
    counts = rows.groupby(GROUP, sort=False).size().reindex(shuffled).to_numpy()
    target = min(250_000, int(counts.sum() * 0.75))
    if target <= 0:
        raise ValueError('No unexposed proxy groups available for the holdout.')
    cutoff = np.searchsorted(counts.cumsum(), target) + 1
    holdout = rows[GROUP].isin(shuffled[:cutoff])
    if (holdout & exposed_rows).any() or rows.loc[holdout, GROUP].isin(exposed_groups).any():
        raise ValueError('Previously explored row/group entered the holdout.')

    train_pos = np.flatnonzero(~holdout.to_numpy())
    train = rows.iloc[train_pos]
    if len(train) < MIN_TRAIN or rows.loc[holdout, TARGET].nunique() != 2:
        raise ValueError('Need at least 1M eligible training rows and both holdout classes.')
    folds = np.full(len(rows), -1, dtype='int8')
    groups = train.groupby(GROUP, sort=False)[TARGET].agg(attacks='sum', size='size')
    groups = groups.iloc[rng.permutation(len(groups))].copy()
    # Cycle through folds within each exact group composition. Offsets spread
    # the remainder of small strata across folds rather than favoring fold zero.
    strata = groups.groupby(['attacks', 'size'], sort=False)
    groups['fold'] = (strata.cumcount() + strata.ngroup()) % 3
    train_folds = train[GROUP].map(groups['fold']).to_numpy(dtype='int8')
    folds[train_pos] = train_folds
    scores = []
    for number in range(3):
        valid = train_folds == number
        y_fit, y_valid = train.loc[~valid, TARGET], train.loc[valid, TARGET]
        if y_fit.nunique() != 2 or y_valid.nunique() != 2:
            raise ValueError(f'Both classes are required for fold {number}.')
        scores.append({'fold': number, 'fit_rows': len(y_fit), 'validation_rows': len(y_valid),
                       'fit_attacks': int(y_fit.sum()), 'validation_attacks': int(y_valid.sum())})
    if not np.array_equal(folds == -1, holdout.to_numpy()):
        raise ValueError('Every eligible training row must belong to a validation fold.')
    rows['validation_fold'] = folds
    if rows.groupby(GROUP, sort=False)['validation_fold'].nunique().gt(1).any():
        raise ValueError('A flow proxy crosses partition or validation-fold boundaries.')

    report = {**source_report, 'seed': SEED, 'task1_exposed_rows': int(exposed_rows.sum()),
              'task1_exposed_groups': len(exposed_groups), 'holdout_candidate_groups': len(candidate_groups),
              'train_rows': len(train), 'train_attacks': int(train[TARGET].sum()),
              'holdout_rows': int(holdout.sum()), 'holdout_attacks': int(rows.loc[holdout, TARGET].sum()),
              'row_overlap': 0, 'flow_proxy_overlap': 0, 'task1_to_holdout_proxy_overlap': 0,
              'all_cv_fits_at_least_1m': all(s['fit_rows'] >= MIN_TRAIN for s in scores),
              'cv_folds': scores,
              'cv_strategy': 'seeded round-robin by proxy group size and attack count',
              'holdout_role': 'reserved same-source proxy-group holdout'}
    manifest = output / 'partition_manifest.parquet'
    if manifest.exists() and not rows.equals(pd.read_parquet(manifest)):
        raise ValueError('Partition differs from saved manifest. Choose a new experiment folder.')
    rows.to_parquet(manifest, index=False)
    pd.DataFrame(scores).to_csv(output / 'fold_counts.csv', index=False)
    (output / 'split_report.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--task1-input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    opts = parser.parse_args()
    opts.output.mkdir(parents=True, exist_ok=True)
    path, source_report = scan(opts.source, opts.output)
    print(json.dumps(reserve_partitions(path, opts.task1_input, opts.output, source_report), indent=2))


if __name__ == '__main__':
    main()

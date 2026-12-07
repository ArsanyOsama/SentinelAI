"""Full-scale Task 3 workflow. Importing this module does not fit a model."""
import hashlib
import json
import platform
import tempfile
from pathlib import Path
from time import perf_counter
import warnings

import joblib
import numpy as np
import pandas as pd
import pyarrow.parquet as pq
import sklearn
from sklearn.base import clone
from sklearn.metrics import (accuracy_score, average_precision_score, confusion_matrix,
                             f1_score, precision_recall_curve, precision_score,
                             recall_score, roc_auc_score, roc_curve)
from threadpoolctl import threadpool_limits

from task3_models import default_pipelines

MIN_ROWS = 1_000_000
BATCH_ROWS = 50_000
SEARCH = {
    'Logistic Regression': [{'C': 0.1}, {'C': 1.0, 'class_weight': 'balanced'}],
    'Decision Tree': [{'max_depth': 12, 'min_samples_leaf': 25},
                      {'max_depth': 24, 'min_samples_leaf': 50}],
    'Random Forest': [{'max_depth': 16, 'min_samples_leaf': 10},
                      {'max_depth': 24, 'min_samples_leaf': 20}],
}


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write_json(path, data):
    temporary = path.with_suffix('.pending')
    temporary.write_text(json.dumps(data, indent=2, default=str), encoding='utf-8')
    temporary.replace(path)


def configure_run(folder, output, jobs=2, program_folder=None):
    """Verify the frozen inputs and checkpoint identity before using them."""
    output.mkdir(parents=True, exist_ok=True)
    program_folder = program_folder or folder
    input_names = ['eligible_inputs.parquet', 'partition_manifest.parquet',
                   'split_report.json', 'feature_contract.json']
    expected = json.loads((folder / 'input_checksums.json').read_text(encoding='utf-8'))
    observed = {name: digest(folder / name) for name in input_names}
    if observed != expected:
        raise ValueError('The staged inputs differ from the verified Task 3 handover.')

    contract = json.loads((folder / 'feature_contract.json').read_text(encoding='utf-8'))
    report = json.loads((folder / 'split_report.json').read_text(encoding='utf-8'))
    if report['raw_sha256'] != contract['source_sha256']:
        raise ValueError('Split and feature contract have different source fingerprints.')
    manifest = pd.read_parquet(folder / 'partition_manifest.parquet')
    groups = manifest['flow_proxy']
    fold_ids = manifest['validation_fold']
    if not manifest['__row_offset'].is_unique or set(fold_ids) != {-1, 0, 1, 2}:
        raise ValueError('Frozen partition has invalid row or fold identifiers.')
    if manifest.groupby(groups, sort=False)['validation_fold'].nunique().gt(1).any():
        raise ValueError('A flow proxy crosses frozen fold boundaries.')
    if pq.ParquetFile(folder / 'eligible_inputs.parquet').metadata.num_rows != len(manifest):
        raise ValueError('The inputs and frozen manifest have different row counts.')
    for fold in report['cv_folds']:
        fit = fold_ids.ge(0) & fold_ids.ne(fold['fold'])
        valid = fold_ids.eq(fold['fold'])
        if int(fit.sum()) != fold['fit_rows'] or int(fit.sum()) < MIN_ROWS:
            raise ValueError('The frozen fold does not meet the 1M fit-row requirement.')
        if int(valid.sum()) != fold['validation_rows']:
            raise ValueError('Frozen validation count mismatch.')
        if int(manifest.loc[fit, 'Label'].sum()) != fold['fit_attacks']:
            raise ValueError('Frozen training class count mismatch.')
        if int(manifest.loc[valid, 'Label'].sum()) != fold['validation_attacks']:
            raise ValueError('Frozen validation class count mismatch.')
    if int(fold_ids.eq(-1).sum()) != report['holdout_rows']:
        raise ValueError('Frozen holdout count mismatch.')

    code = ['task3_training.py', 'task3_models.py', 'task3_data.py', 'task1_tools.py', 'task2_tools.py']
    details = {'inputs': observed, 'code': {name: digest(program_folder / name) for name in code},
               'python': platform.python_version(), 'sklearn': sklearn.__version__,
               'numpy': np.__version__, 'pandas': pd.__version__, 'joblib': joblib.__version__,
               'jobs': jobs, 'search': SEARCH, 'metric': 'average_precision',
               'threshold_rule': 'maximize positive-class F1 on winner pooled OOF probabilities'}
    plan = output / 'run_plan.json'
    if plan.exists() and json.loads(plan.read_text(encoding='utf-8')) != details:
        raise ValueError('These checkpoints belong to a different run plan. Choose a new results folder.')
    write_json(plan, details)
    return contract, report, manifest


def load_inputs(path, manifest, columns, mask):
    """Select the requested partition using its frozen row positions and ordered inputs."""
    offsets = manifest['__row_offset'].to_numpy()
    selected = np.asarray(mask, dtype=bool)
    values = np.empty((int(selected.sum()), len(columns)), dtype=np.float64)
    start = written = 0
    parquet = pq.ParquetFile(path)
    for batch in parquet.iter_batches(batch_size=BATCH_ROWS, columns=[*columns, '__row_offset']):
        end = start + batch.num_rows
        batch_offsets = batch.column(len(columns)).to_numpy()
        if not np.array_equal(batch_offsets, offsets[start:end]):
            raise ValueError('Source rows and split manifest are out of order.')
        keep = selected[start:end]
        count = int(keep.sum())
        if count:
            for j in range(len(columns)):
                values[written:written+count, j] = batch.column(j).to_numpy(zero_copy_only=False)[keep]
        written += count
        start = end
    if start != len(manifest) or written != len(values):
        raise ValueError('Unexpected prepared input row count.')
    y = manifest['Label'].to_numpy(dtype=np.int8)[selected]
    return pd.DataFrame(values, columns=columns), y, offsets[selected]


def probabilities(pipeline, x):
    pos = np.flatnonzero(pipeline.classes_ == 1)
    if len(pos) != 1:
        raise ValueError('The fitted classifier must expose the attack class.')
    score = np.empty(len(x), dtype=np.float64)
    for start in range(0, len(x), BATCH_ROWS):
        stop = min(start + BATCH_ROWS, len(x))
        score[start:stop] = pipeline.predict_proba(x.iloc[start:stop])[:, pos[0]]
    if not np.isfinite(score).all() or np.any((score < 0) | (score > 1)):
        raise ValueError('Invalid attack probabilities.')
    return score


def classification_scores(y, score, threshold=0.5):
    labels = (score >= threshold).astype(np.int8)
    tn, fp, fn, tp = confusion_matrix(y, labels, labels=[0, 1]).ravel().tolist()
    return {'average_precision': float(average_precision_score(y, score)),
            'roc_auc': float(roc_auc_score(y, score)), 'accuracy': float(accuracy_score(y, labels)),
            'precision': float(precision_score(y, labels, zero_division=0)),
            'recall': float(recall_score(y, labels, zero_division=0)),
            'f1': float(f1_score(y, labels, zero_division=0)),
            'false_positive_rate': fp / (fp + tn), 'tn': tn, 'fp': fp, 'fn': fn, 'tp': tp}


def templates(contract, jobs):
    models = default_pipelines(contract)
    models['Random Forest'].set_params(model__n_jobs=jobs)
    return models


def candidate_list(phase):
    if phase == 'default':
        return [(name, 'default', {}) for name in SEARCH]
    if phase == 'tune':
        return [(name, f'tune_{i}', params) for name, grid in SEARCH.items()
                for i, params in enumerate(grid, 1)]
    raise ValueError(f'Unknown phase {phase!r}')


def checkpoint_path(folder, name, variant, fold):
    return folder / f'{name.lower().replace(" ", "_")}_{variant}_fold{fold}.npz'


def save_predictions(path, row, offsets, labels, scores):
    pending = path.with_suffix('.pending')
    with pending.open('wb') as stream:
        predictions = (scores >= row.get('threshold', 0.5)).astype(np.int8)
        np.savez_compressed(stream, metrics=json.dumps(row, default=str),
                            offsets=offsets, labels=labels, probabilities=scores,
                            predicted_labels=predictions)
    pending.replace(path)


def model_size(estimator):
    if hasattr(estimator, 'coef_'):
        return {'size_units': 'coefficients', 'size_count': int(estimator.coef_.size), 'max_fitted_depth': None}
    trees = estimator.estimators_ if hasattr(estimator, 'estimators_') else [estimator]
    return {'size_units': 'tree nodes', 'size_count': sum(int(tree.tree_.node_count) for tree in trees),
            'max_fitted_depth': max(int(tree.get_depth()) for tree in trees)}


def evaluate_fold(pipeline, train, valid, name, variant, fold, params, jobs):
    x_train, y_train, _ = train
    x_valid, y_valid, offsets = valid
    if len(x_train) < MIN_ROWS or set(np.unique(y_train)) != {0, 1} or set(np.unique(y_valid)) != {0, 1}:
        raise ValueError('A CV fit needs 1M rows and both classes in train and validation.')
    if params:
        pipeline.set_params(**{f'model__{key}': value for key, value in params.items()})
    with threadpool_limits(limits=jobs), warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        started = perf_counter()
        pipeline.fit(x_train, y_train)
        fit_seconds = perf_counter() - started
        valid_score = probabilities(pipeline, x_valid)
        train_score = probabilities(pipeline, x_train)
    row = {'model': name, 'variant': variant, 'fold': fold, 'fit_rows': len(x_train),
           'validation_rows': len(x_valid), 'settings': pipeline.named_steps['model'].get_params(deep=False),
           'changed_settings': params, 'fit_seconds': fit_seconds,
           'warnings': sorted({str(w.message) for w in caught}),
           'train_ap': float(average_precision_score(y_train, train_score)),
           'validation_attack_rate': float(y_valid.mean())}
    row.update({f'val_{key}': value for key, value in classification_scores(y_valid, valid_score).items()})
    row.update(model_size(pipeline.named_steps['model']))
    row['ap_gap'] = row['train_ap'] - row['val_average_precision']
    return row, offsets, y_valid, valid_score


def run_cv(phase, input_path, manifest, contract, output, scratch, jobs=2):
    """Fit fresh model pipelines inside frozen folds and reuse only that fold's preparation."""
    checkpoints = output / 'cv_predictions'
    checkpoints.mkdir(exist_ok=True)
    fold_ids = manifest['validation_fold']
    columns = contract['source_input_columns']
    models = templates(contract, jobs)
    rows = []
    for fold in (0, 1, 2):
        train = valid = None
        with tempfile.TemporaryDirectory(dir=scratch, prefix=f'{phase}_{fold}_') as cache:
            memory = joblib.Memory(cache, verbose=0)
            for name, variant, params in candidate_list(phase):
                path = checkpoint_path(checkpoints, name, variant, fold)
                if path.exists():
                    with np.load(path, allow_pickle=False) as saved:
                        row = json.loads(saved['metrics'].item())
                        expected = manifest.loc[fold_ids.eq(fold), '__row_offset'].to_numpy()
                        if not np.array_equal(saved['offsets'], expected):
                            raise ValueError(f'Checkpoint has invalid validation offsets: {path.name}')
                else:
                    print(f'Fold {fold + 1}/3 | {name} | {variant}', flush=True)
                    if train is None:
                        train = load_inputs(input_path, manifest, columns, fold_ids.ge(0) & fold_ids.ne(fold))
                        valid = load_inputs(input_path, manifest, columns, fold_ids.eq(fold))
                    pipeline = clone(models[name]).set_params(memory=memory)
                    row, offsets, labels, scores = evaluate_fold(pipeline, train, valid, name, variant, fold, params, jobs)
                    save_predictions(path, row, offsets, labels, scores)
                    del pipeline, offsets, labels, scores
                    print(f"  AP={row['val_average_precision']:.4f} | fit={row['fit_seconds']:.1f}s", flush=True)
                rows.append(row)
            del train, valid
    frame = pd.DataFrame(rows)
    frame.to_csv(output / f'{phase}_fold_metrics.csv', index=False)
    return frame


def compare(defaults, tuned, output):
    combined = pd.concat([defaults, tuned], ignore_index=True)
    summary = combined.groupby(['model', 'variant'], sort=False).agg(
        cv_ap=('val_average_precision', 'mean'), ap_std=('val_average_precision', 'std'),
        train_ap=('train_ap', 'mean'), train_validation_gap=('ap_gap', 'mean'),
        accuracy=('val_accuracy', 'mean'), precision=('val_precision', 'mean'),
        recall=('val_recall', 'mean'), f1=('val_f1', 'mean'), roc_auc=('val_roc_auc', 'mean'),
        false_positive_rate=('val_false_positive_rate', 'mean'), fit_seconds=('fit_seconds', 'mean'),
        size_count=('size_count', 'mean'), size_units=('size_units', 'first'),
        max_fitted_depth=('max_fitted_depth', 'max'),
        settings=('changed_settings', 'first'), warning_folds=('warnings', lambda xs: sum(bool(x) for x in xs)),
    ).reset_index()
    # Use a fixed tie rule so reruns select the same candidate.
    ranked = summary.assign(is_default=summary['variant'].eq('default')).sort_values(
        ['cv_ap', 'is_default', 'ap_std', 'model', 'variant'],
        ascending=[False, False, True, True, True],
    ).drop(columns='is_default')
    best_tuned = ranked.loc[ranked['variant'].ne('default')].drop_duplicates('model')
    best = ranked.iloc[0]
    head_to_head = summary.loc[summary['variant'].eq('default')].merge(
        best_tuned, on='model', suffixes=('_default', '_tuned'), validate='one_to_one')
    summary.to_csv(output / 'cv_all_candidates.csv', index=False)
    head_to_head.to_csv(output / 'default_vs_tuned.csv', index=False)
    return summary, head_to_head, best


def comparison_notes(comparison, best, output):
    lines = [f"Selected {best['model']} ({best['variant']}) with the highest mean validation AP, "
             f"{best['cv_ap']:.4f} (fold SD {best['ap_std']:.4f})."]
    for row in comparison.itertuples(index=False):
        delta = row.cv_ap_tuned - row.cv_ap_default
        lines.append(f'{row.model}: tuned minus default validation AP {delta:+.4f}. '
                     f'Train–validation AP gaps were {row.train_validation_gap_default:.4f} and '
                     f'{row.train_validation_gap_tuned:.4f}. Mean size changed from '
                     f'{row.size_count_default:,.0f} to {row.size_count_tuned:,.0f} {row.size_units_tuned}. '
                     f'Mean fit time changed from {row.fit_seconds_default:.1f}s to {row.fit_seconds_tuned:.1f}s.')
    lines.append('Read the gaps with the fold spread and class support. Coefficient counts and tree nodes describe size within each model family and use different units.')
    (output / 'comparison_notes.md').write_text('\n\n'.join(lines) + '\n', encoding='utf-8')
    return lines


def choose_threshold(best, manifest, output):
    name, variant = best['model'], best['variant']
    outcomes, scores = [], []
    for fold in (0, 1, 2):
        file = checkpoint_path(output / 'cv_predictions', name, variant, fold)
        expected = manifest.loc[manifest['validation_fold'].eq(fold)]
        with np.load(file, allow_pickle=False) as saved:
            np.testing.assert_array_equal(saved['offsets'], expected['__row_offset'])
            np.testing.assert_array_equal(saved['labels'], expected['Label'])
            outcomes.append(saved['labels'])
            scores.append(saved['probabilities'])
    y, score = np.concatenate(outcomes), np.concatenate(scores)
    precision, recall, thresholds = precision_recall_curve(y, score)
    denominator = precision[:-1] + recall[:-1]
    f1 = np.divide(2 * precision[:-1] * recall[:-1], denominator,
                   out=np.zeros_like(denominator), where=denominator > 0)
    threshold = float(thresholds[np.flatnonzero(f1 == f1.max())[-1]])
    decision = {'model': name, 'variant': variant, 'params': best['settings'],
                'cv_ap': float(best['cv_ap']), 'cv_ap_std': float(best['ap_std']),
                'threshold': threshold, 'selection': 'highest mean validation average precision',
                'threshold_selection': 'best pooled out-of-fold attack F1',
                'threshold_oof_metrics': classification_scores(y, score, threshold)}
    target = output / 'selection.json'
    if target.exists() and json.loads(target.read_text(encoding='utf-8')) != decision:
        raise ValueError('Selection changed inside this run version.')
    write_json(target, decision)
    return decision


def fit_winner(decision, input_path, manifest, contract, output, jobs=2):
    path = output / 'winner.joblib'
    if path.exists():
        artifact = joblib.load(path)
        if artifact['selection'] != decision:
            raise ValueError('Saved model belongs to a different selection.')
        return path
    train = manifest['validation_fold'].ge(0)
    x, y, _ = load_inputs(input_path, manifest, contract['source_input_columns'], train)
    if len(x) < MIN_ROWS:
        raise ValueError('Final fit needs at least 1M rows.')
    model = templates(contract, jobs)[decision['model']]
    model.set_params(**{f'model__{key}': value for key, value in decision['params'].items()})
    with threadpool_limits(limits=jobs), warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        started = perf_counter()
        model.fit(x, y)
        elapsed = perf_counter() - started
    names = model.named_steps['prepare'].get_feature_names_out().tolist()
    artifact = {'pipeline': model, 'selection': decision, 'fit_rows': len(x),
                'fit_seconds': elapsed, 'fit_warnings': sorted({str(w.message) for w in caught}),
                'model_size': model_size(model.named_steps['model']),
                'processed_feature_names': names, 'input_features': contract['source_input_columns']}
    pending = path.with_suffix('.pending')
    joblib.dump(artifact, pending, compress=3)
    pending.replace(path)
    write_json(output / 'processed_feature_names.json', names)
    return path


def evaluate_holdout(path, input_path, manifest, output, jobs=2):
    artifact = joblib.load(path)
    holdout = manifest['validation_fold'].eq(-1)
    checkpoint = output / 'holdout_predictions.npz'
    model_hash = digest(path)
    if checkpoint.exists():
        with np.load(checkpoint, allow_pickle=False) as saved:
            row = json.loads(saved['metrics'].item())
            if row['model_sha256'] != model_hash:
                raise ValueError('Holdout predictions belong to a different fitted model.')
            np.testing.assert_array_equal(saved['offsets'], manifest.loc[holdout, '__row_offset'])
            np.testing.assert_array_equal(saved['labels'], manifest.loc[holdout, 'Label'])
            y, score = saved['labels'], saved['probabilities']
    else:
        x, y, offsets = load_inputs(input_path, manifest, artifact['input_features'], holdout)
        with threadpool_limits(limits=jobs):
            score = probabilities(artifact['pipeline'], x)
        threshold = artifact['selection']['threshold']
        row = {'rows': len(x), 'attacks': int(y.sum()), 'fit_rows': artifact['fit_rows'],
               'fit_seconds': artifact['fit_seconds'], 'fit_warnings': artifact['fit_warnings'],
               'model_sha256': model_hash, 'threshold': threshold, **classification_scores(y, score, threshold)}
        save_predictions(checkpoint, row, offsets, y, score)
    write_json(output / 'final_metrics.json', row)
    return row, y, score


def plot_final(metrics, y, scores, output):
    import matplotlib.pyplot as plt
    from sklearn.metrics import ConfusionMatrixDisplay

    _, axes = plt.subplots(1, 3, figsize=(14, 4))
    ConfusionMatrixDisplay(np.array([[metrics['tn'], metrics['fp']], [metrics['fn'], metrics['tp']]]),
                           display_labels=['Benign', 'Attack']).plot(ax=axes[0], colorbar=False)
    precision, recall, _ = precision_recall_curve(y, scores)
    fpr, tpr, _ = roc_curve(y, scores)
    axes[1].plot(recall, precision)
    axes[1].axhline(y.mean(), color='gray', linestyle='--', label='Attack prevalence')
    axes[1].set(xlabel='Recall', ylabel='Precision', title='Precision–recall')
    axes[1].legend()
    axes[2].plot(fpr, tpr)
    axes[2].set(xlabel='False-positive rate', ylabel='True-positive rate', title='ROC')
    plt.tight_layout()
    plt.savefig(output / 'final_diagnostics.png', dpi=140)
    plt.show()
    plt.close()


def reload_check(path, input_path, manifest, output, jobs=2):
    """Compare a fresh load to probabilities already recorded for the first sample rows."""
    mask = manifest['validation_fold'].eq(-1)
    positions = np.flatnonzero(mask.to_numpy())[:5]
    selected = np.zeros(len(manifest), dtype=bool)
    selected[positions] = True
    artifact = joblib.load(path)
    x, _, offsets = load_inputs(input_path, manifest, artifact['input_features'], selected)
    with threadpool_limits(limits=jobs):
        new_scores = probabilities(artifact['pipeline'], x)
    with np.load(output / 'holdout_predictions.npz', allow_pickle=False) as saved:
        np.testing.assert_array_equal(offsets, saved['offsets'][:len(offsets)])
        np.testing.assert_allclose(new_scores, saved['probabilities'][:len(offsets)], rtol=1e-8, atol=1e-10)
        threshold = artifact['selection']['threshold']
        labels = (new_scores >= threshold).astype(int)
        np.testing.assert_array_equal(labels, saved['probabilities'][:len(offsets)] >= threshold)
    result = pd.DataFrame({'source_row_offset': offsets, 'attack_probability': new_scores, 'predicted_label': labels})
    result.to_csv(output / 'reload_check.csv', index=False)
    return result

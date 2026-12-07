"""Task 2 preparation, fresh model pipelines, and a small development timing pilot."""
import json
import platform
from time import perf_counter

import numpy as np
import pandas as pd
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

from task3_data import SEED, TARGET, features


def make_preparation(contract):
    if contract['source_input_columns'] != features.SOURCE_INPUTS:
        raise ValueError('The Task 2 feature contract differs from the input helper.')
    if contract['source_sha256'] != features.RAW_SHA256 or contract['version'] != features.VERSION:
        raise ValueError('The Task 2 feature contract differs from the reviewed source or helper version.')
    roles = contract['feature_roles']
    numeric = Pipeline([
        ('impute', SimpleImputer(strategy='median', add_indicator=True, keep_empty_features=True)),
        ('scale', StandardScaler()),
    ])
    categorical = Pipeline([
        ('impute', SimpleImputer(strategy='constant', fill_value='__MISSING__', keep_empty_features=True)),
        ('encode', OneHotEncoder(handle_unknown='ignore', min_frequency=20,
                                sparse_output=True, dtype=np.float32)),
    ])
    binary = SimpleImputer(strategy='constant', fill_value=0, keep_empty_features=True)
    preprocess = ColumnTransformer([
        ('numeric', numeric, roles['numeric']),
        ('categorical', categorical, roles['categorical']),
        ('binary', binary, roles['binary']),
    ], remainder='drop', sparse_threshold=1.0, verbose_feature_names_out=True)
    return Pipeline([('row_features', features.RowFeatures()), ('preprocess', preprocess)])


def default_pipelines(contract):
    models = {
        'Logistic Regression': LogisticRegression(random_state=SEED),
        'Decision Tree': DecisionTreeClassifier(random_state=SEED),
        'Random Forest': RandomForestClassifier(random_state=SEED),
    }
    return {name: Pipeline([('prepare', make_preparation(contract)), ('model', model)])
            for name, model in models.items()}


def timing_pilot(task1_input, contract, output):
    """Keep the reserved Task 3 holdout outside this runtime check."""
    data = pd.read_parquet(task1_input, columns=[*features.SOURCE_INPUTS, TARGET])
    positions = np.random.default_rng(SEED).permutation(len(data))[:30_000]
    fit, predict = data.iloc[positions[:24_000]], data.iloc[positions[24_000:]]
    x_fit, x_predict = fit[features.SOURCE_INPUTS], predict[features.SOURCE_INPUTS]
    if fit[TARGET].nunique() != 2:
        raise ValueError('The pilot needs both classes.')
    results = []
    for name, pipeline in default_pipelines(contract).items():
        start = perf_counter()
        pipeline.fit(x_fit, fit[TARGET])
        fitted = perf_counter()
        probability = pipeline.predict_proba(x_predict)
        elapsed = perf_counter() - fitted
        if probability.shape != (len(x_predict), 2) or not np.isfinite(probability).all():
            raise ValueError(f'Invalid pilot output from {name}.')
        prep = pipeline.named_steps['prepare']
        names = prep.get_feature_names_out()
        if len(set(names)) != len(names):
            raise ValueError(f'Duplicate processed feature names from {name}.')
        results.append({'model': name, 'fit_rows': len(fit), 'prediction_rows': len(predict),
                        'fit_attacks': int(fit[TARGET].sum()), 'processed_columns': len(names),
                        'fit_seconds': round(fitted - start, 3), 'predict_seconds': round(elapsed, 3)})
        print(results[-1], flush=True)
    table = pd.DataFrame(results)
    table.to_csv(output / 'timing_pilot.csv', index=False)
    versions = {'python': platform.python_version(), 'scikit_learn': sklearn.__version__,
                'pandas': pd.__version__, 'numpy': np.__version__}
    (output / 'pilot_environment.json').write_text(json.dumps(versions, indent=2), encoding='utf-8')
    return table

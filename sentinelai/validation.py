"""Validate a small batch against the documented flow input schema."""
import csv
from io import StringIO

import numpy as np
import pandas as pd

PORTS = ("L4_SRC_PORT", "L4_DST_PORT")
FLAGS = ("TCP_FLAGS", "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS")
CODES = ("PROTOCOL", "L7_PROTO", "ICMP_TYPE", "ICMP_IPV4_TYPE", "DNS_QUERY_TYPE",
         "FTP_COMMAND_RET_CODE")
MAX_ROWS = 1000
MAX_BYTES = 2_000_000


def validate(frame, columns):
    rows, errors = validate_batch(frame, columns)
    if not errors.empty:
        raise ValueError(errors.iloc[0]["Issue"])
    return rows


def read_batch(content, columns):
    if len(content) > MAX_BYTES:
        raise ValueError("The CSV must be under 2 MB.")
    try:
        reader = csv.reader(StringIO(content.decode("utf-8-sig")), strict=True)
        header = next(reader, [])
        check_columns(header, columns)
        records, problems = [], []
        for number, record in enumerate(reader, 1):
            if number > MAX_ROWS:
                raise ValueError("Provide between 1 and 1,000 flow rows.")
            if len(record) != len(header):
                problems.append({"Row": number, "Issue": f"Expected {len(header)} fields; found {len(record)}."})
            else:
                records.append((number, record))
    except (UnicodeError, csv.Error) as exc:
        raise ValueError("The upload must be a well-formed UTF-8 CSV.") from exc
    if not records and not problems:
        raise ValueError("The CSV contains no flow records.")
    if not records:
        return pd.DataFrame(columns=columns), pd.DataFrame(problems)
    rows, errors = validate_batch(pd.DataFrame([row for _, row in records], columns=header,
                                               index=[number for number, _ in records]), columns)
    combined = pd.concat([errors, pd.DataFrame(problems)], ignore_index=True)
    return rows, combined.sort_values("Row")


def check_columns(observed, columns):
    missing = set(columns) - set(observed)
    if missing or set(observed) - set(columns) or len(set(observed)) != len(observed):
        raise ValueError(f"Use the exact columns in the CSV template. Missing: {', '.join(sorted(missing)) or 'none'}.")


def validate_batch(frame, columns):
    if not 1 <= len(frame) <= MAX_ROWS:
        raise ValueError("Provide between 1 and 1,000 flow rows.")
    check_columns(frame.columns, columns)
    parsed = pd.DataFrame(index=frame.index)
    problems = pd.Series("", index=frame.index)
    for column in columns:
        raw = frame[column].astype("string").str.strip().replace("", pd.NA)
        values = pd.to_numeric(raw, errors="coerce").astype(float)
        invalid = raw.notna() & ~np.isfinite(values)
        problems.loc[invalid & problems.eq("")] = f"{column} must contain finite numbers or blanks."
        problems.loc[values.lt(0) & problems.eq("")] = f"{column} cannot be negative."
        if column in PORTS + FLAGS + CODES:
            fractional = values.notna() & values.ne(np.floor(values))
            problems.loc[fractional & problems.eq("")] = f"{column} must use whole-number codes."
        limit = 65535 if column in PORTS else 255 if column in FLAGS or column == "PROTOCOL" else None
        if limit is not None:
            problems.loc[values.gt(limit) & problems.eq("")] = f"{column} must be between 0 and {limit}."
        parsed[column] = values
    problems.loc[parsed.isna().all(axis=1) & problems.eq("")] = "Provide at least one observed feature."
    rejected = problems.ne("")
    errors = pd.DataFrame({"Row": problems.index[rejected], "Issue": problems[rejected].to_numpy()})
    return parsed.loc[~rejected], errors

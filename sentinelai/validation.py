"""Validate a small batch against the documented flow input schema."""
import numpy as np
import pandas as pd

PORTS = ("L4_SRC_PORT", "L4_DST_PORT")
FLAGS = ("TCP_FLAGS", "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS")
CODES = ("PROTOCOL", "L7_PROTO", "ICMP_TYPE", "ICMP_IPV4_TYPE", "DNS_QUERY_TYPE",
         "FTP_COMMAND_RET_CODE")


def validate(frame, columns):
    if not 1 <= len(frame) <= 1000:
        raise ValueError("Provide between 1 and 1,000 flow rows.")
    missing = set(columns) - set(frame.columns)
    extra = set(frame.columns) - set(columns)
    if missing or extra or not frame.columns.is_unique:
        raise ValueError(f"Use exactly the feature contract columns. Missing: {sorted(missing)}. Extra: {sorted(extra)}.")
    parsed = pd.DataFrame(index=frame.index)
    for column in columns:
        raw = frame[column].astype("string").str.strip().replace("", pd.NA)
        values = pd.to_numeric(raw, errors="coerce").astype(float)
        observed = values.dropna()
        if (raw.notna() & values.isna()).any() or not np.isfinite(observed).all():
            raise ValueError(f"{column} must contain finite numbers or blanks.")
        if observed.lt(0).any():
            raise ValueError(f"{column} cannot be negative.")
        if column in PORTS + FLAGS + CODES and not observed.eq(np.floor(observed)).all():
            raise ValueError(f"{column} must use whole-number codes.")
        limit = 65535 if column in PORTS else 255 if column in FLAGS or column == "PROTOCOL" else None
        if limit is not None and observed.gt(limit).any():
            raise ValueError(f"{column} must be between 0 and {limit}.")
        parsed[column] = values
    if parsed.isna().all(axis=1).any():
        raise ValueError("Every row must contain at least one observed feature.")
    return parsed

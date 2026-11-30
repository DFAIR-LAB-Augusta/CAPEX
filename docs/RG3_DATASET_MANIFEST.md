# RG3 dataset manifest

Keep dataset manifests outside Git with private permissions. Each completed session should record an immutable session ID, capture and extraction hashes, start/end UTC, software revision, inventory revision, intended collection condition, and quality status. Assign train/calibration/test splits at session level, never by random rows from the same session. Preserve benign drift conditions separately from class labels. Record externally supplied ground-truth evidence independently; unknown or ambiguous labels must not be silently converted to benign. No active experiment execution is implied by this metadata contract.

A session may enter the dataset only after capture verification, extraction verification, and independent packet accounting pass. An interrupted or failed session remains quarantined until reviewed. Retain all original evidence.

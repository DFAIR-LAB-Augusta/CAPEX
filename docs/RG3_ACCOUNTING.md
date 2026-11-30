# Large capture accounting

Independent packet accounting writes tshark frame numbers to a temporary file and counts lines without loading all packet identifiers into memory. Negative flow packet counts fail verification. Temporary storage must have enough free space; configure TMPDIR on an appropriate private filesystem if necessary. This change bounds accounting memory, not the memory used by CICFlowMeter itself. Retain all raw evidence on failures.

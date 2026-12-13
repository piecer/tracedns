"""Print one validated local Docker --iidfile digest, even without a final LF."""
from pathlib import Path
import re
import sys


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('usage: docker_image_id.py IMAGE_ID_FILE')
    try:
        with Path(sys.argv[1]).open('rb') as source:
            # One more byte than a complete digest plus optional newline.
            value = source.read(73)
    except OSError:
        sys.exit('cannot read Docker image ID')
    match = re.fullmatch(rb'(sha256:[a-f0-9]{64})\n?', value)
    if not match:
        sys.exit('invalid Docker image ID')
    print(match[1].decode('ascii'))

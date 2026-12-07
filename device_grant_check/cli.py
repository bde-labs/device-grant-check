import argparse
import contextlib
import json
import sys
from .rules import check
from .transcript import InputError, load


def main(argv=None, stdout=None, stderr=None, opener=open):
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    parser = argparse.ArgumentParser(prog='device-grant-check', allow_abbrev=False)
    parser.add_argument('file')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--strict', action='store_true')
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    try:
        try:
            with opener(args.file, 'rb') as handle:
                data = handle.read(1048577)
        except OSError:
            raise InputError('cannot read the transcript file')
        if len(data) > 1048576:
            raise InputError('the transcript file is larger than 1048576 bytes')
        findings = check(load(data))
    except InputError as exc:
        print('device-grant-check: error: ' + exc.reason, file=stderr)
        return 2
    if args.strict:
        findings = [f._replace(severity='error') if f.severity == 'warning' else f for f in findings]
    counts = {kind: sum(f.severity == kind for f in findings) for kind in ('error', 'warning', 'info')}
    result = 'FAIL' if counts['error'] else 'PASS'
    if args.json:
        report = {'errors': counts['error'], 'warnings': counts['warning'], 'info': counts['info'], 'file': args.file,
                  'findings': [f._asdict() for f in findings], 'result': result, 'strict': args.strict}
        print(json.dumps(report, sort_keys=True, ensure_ascii=True, indent=2), file=stdout)
    else:
        for f in findings:
            print('%s: %s: %s: %s' % f, file=stdout)
        print('%s: %s (%s errors, %s warnings, %s info)' % (json.dumps(args.file), result, counts['error'], counts['warning'], counts['info']), file=stdout)
    return 1 if counts['error'] else 0


if __name__ == '__main__':
    sys.exit(main())

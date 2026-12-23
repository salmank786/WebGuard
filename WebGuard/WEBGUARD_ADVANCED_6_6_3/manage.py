# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Admin commands:  python manage.py reset-password [username] | waiting | approve EMAIL"""
import getpass, sys
from secure import accounts, store

if __name__ == '__main__':
    if sys.argv[1:] == ['waiting']:
        sys.exit('\n'.join(f'{e}  ({f} {l})' for e, f, l in accounts.waiting()) or 'No accounts waiting.')
    if len(sys.argv) == 3 and sys.argv[1] == 'approve':
        sys.exit('Approved.' if accounts.approve(sys.argv[2]) else 'No such account.')
    if len(sys.argv) < 2 or sys.argv[1] != 'reset-password':
        sys.exit(__doc__)
    name = sys.argv[2] if len(sys.argv) > 2 else 'admin'
    name = accounts.clean(name)
    if name != 'admin' and not accounts.exists(name):
        sys.exit('No such account.')
    try:
        store.set_password(name, getpass.getpass('New password: '))
    except ValueError as exc:
        sys.exit(str(exc))
    print('Password saved for', name)

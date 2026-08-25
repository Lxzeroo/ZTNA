#!/usr/bin/env python3
"""Django's command-line utility for the PyZTNA control plane.

Run:
    python manage.py migrate
    python manage.py createsuperuser
    python manage.py runserver 127.0.0.1:9300
"""
import os
import sys


def main():
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "controlplane_site.settings")
    try:
        from django.core.management import execute_from_command_line
    except ImportError as exc:
        raise ImportError(
            "Couldn't import Django. Is it installed? Run "
            "`pip install -r requirements.txt` (Django is the control "
            "plane's one deliberate dependency beyond the stdlib-only "
            "core -- see requirements.txt)."
        ) from exc
    execute_from_command_line(sys.argv)


if __name__ == "__main__":
    main()

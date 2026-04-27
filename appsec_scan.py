#!/usr/bin/env python3
"""Точка входа для запуска проекта без установки пакета.

Такой wrapper удобен для портфолио-репозитория: пользователь может сразу
выполнить `python3 appsec_scan.py ...`, а основная логика остается внутри
пакета `appsec_framework`.
"""

from appsec_framework.cli import main


if __name__ == "__main__":
    raise SystemExit(main())

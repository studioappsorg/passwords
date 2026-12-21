"""Errors as RFC 9457 problem details (studioapps.common.problems)."""

from __future__ import annotations

import logging

from studioapps.common.problems import ProblemError, Problems

__all__ = ["ProblemError", "install", "problems"]

problems = Problems("https://getstudioapps.com/problems/", logging.getLogger("passwords"))
install = problems.install

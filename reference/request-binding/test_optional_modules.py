"""Concurrent first use of the optional local binding modules."""
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from contextlib import contextmanager
from importlib.machinery import SourceFileLoader
import sys
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import request_binding as b


@contextmanager
def unloaded(name):
    missing = object()
    previous = sys.modules.pop(name, missing)
    try:
        yield
    finally:
        if previous is missing:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous


class OptionalModuleTests(unittest.TestCase):
    modules = (("durable_state", b.durable_state_module, "DurableStateStore", "STATE_MODULE_CHANGED"),
               ("caller_authority", b.caller_authority_module, "descriptor", "CALLER_MODULE_CHANGED"))

    def concurrent_loads(self, name, load, entry, *, fail_first):
        initializing, resume, second_started = Event(), Event(), Event()
        execute = SourceFileLoader.exec_module

        def pause_first(loader, module):
            if module.__name__ == name and not initializing.is_set():
                initializing.set()
                if not resume.wait(10):
                    raise RuntimeError("module initialization did not resume")
                if fail_first:
                    raise ImportError("first load interrupted")
            execute(loader, module)

        def second_lookup():
            second_started.set()
            module = load()
            self.assertTrue(callable(getattr(module, entry)))
            return module

        with patch.object(SourceFileLoader, "exec_module", pause_first), ThreadPoolExecutor(2) as pool:
            first = pool.submit(load)
            try:
                self.assertTrue(initializing.wait(10))
                second = pool.submit(second_lookup)
                self.assertTrue(second_started.wait(10))
                with self.assertRaises(TimeoutError):
                    second.result(timeout=0.2)
            finally:
                resume.set()
            return first, second.result(timeout=10)

    def test_concurrent_callers_share_a_fully_initialized_module(self):
        for name, load, entry, _ in self.modules:
            with self.subTest(name=name), unloaded(name):
                first, second = self.concurrent_loads(name, load, entry, fail_first=False)
                self.assertIs(first.result(), second)

    def test_waiting_caller_retries_after_first_load_fails(self):
        for name, load, entry, _ in self.modules:
            with self.subTest(name=name), unloaded(name):
                first, second = self.concurrent_loads(name, load, entry, fail_first=True)
                with self.assertRaisesRegex(ImportError, "first load interrupted"):
                    first.result()
                self.assertIs(second, sys.modules[name])
                self.assertIs(second, load())

    def test_failed_import_is_removed_and_can_be_retried(self):
        for failure in (ImportError, KeyboardInterrupt):
            for name, load, entry, _ in self.modules:
                with self.subTest(name=name, failure=failure), unloaded(name):
                    with patch.object(SourceFileLoader, "exec_module", side_effect=failure("interrupted")):
                        with self.assertRaisesRegex(failure, "interrupted"):
                            load()
                    self.assertNotIn(name, sys.modules)
                    self.assertTrue(callable(getattr(load(), entry)))
                    self.assertIs(load(), sys.modules[name])

    def test_occupied_name_still_checks_the_installed_path(self):
        for name, load, _, cause in self.modules:
            with self.subTest(name=name), unloaded(name):
                sys.modules[name] = SimpleNamespace(__file__=__file__)
                with self.assertRaisesRegex(b.Invalid, cause):
                    load()


if __name__ == "__main__":
    unittest.main()

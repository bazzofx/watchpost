"""An any-arguments exception drops every successful run of one program, and nothing else."""

from watchpost import endpoints, process_learning

from .test_process_learning import Base, audit_event

SED = "/usr/bin/sed"


def sed(*args, **kw):
    return audit_event(("sed", *args), SED, **kw)


class AnyArgsTests(Base):
    def setUp(self):
        super().setUp()
        self.send(sed("1,2d"))

    def add(self, conditions=None, acknowledge=True):
        return process_learning.add_exception(self.conn, "web01", conditions or {"exe": SED, "any_args": True},
                                              "text filtering noise", 0, "admin", acknowledge)

    def test_every_run_is_dropped_whatever_its_arguments_folder_or_terminal(self):
        self.add()
        before = self.stored()
        out = self.send(sed("1,2d"), sed("-i", "s/a/b/", "/tmp/x", cwd="/tmp"), sed("-n", "p", tty="pts0", uid=1000))
        self.assertEqual((out["suppressed"], self.stored()), (3, before))

    def test_failed_watched_and_other_programs_are_still_stored(self):
        self.add()
        before = self.stored()
        self.send(sed("x", success="no", exit_code=-13), sed("y", key="wp_sensitive"),
                  audit_event(("sort",), "/usr/bin/sort"), audit_event(("sed",), "/tmp/sed"))
        self.assertEqual(self.stored(), before + 4)

    def test_it_needs_a_confirmation_and_a_safe_program_path(self):
        with self.assertRaises(endpoints.EndpointError):
            self.add(acknowledge=False)
        for bad in ({"exe": "/tmp/sed", "any_args": True}, {"exe": "sed", "any_args": True},
                    {"exe": SED, "any_args": True, "cwd": "/"}):
            with self.assertRaises(endpoints.EndpointError):
                self.add(bad)

    def test_a_user_number_narrows_it_and_search_shows_it(self):
        self.add({"exe": SED, "any_args": True, "uid": 0})
        before = self.stored()
        self.send(sed("p", uid=1000))
        self.assertEqual(self.stored(), before + 1)
        out = process_learning.search(self.conn, "web01", "sed")
        self.assertEqual([x["args"] for x in out["exceptions"]], [["sed", "*"]])

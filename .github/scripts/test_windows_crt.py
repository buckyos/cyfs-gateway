from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]


class WindowsCrtTests(unittest.TestCase):
    def test_gateway_release_checks_the_staged_app_before_archiving(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/build-windows.yml").read_text())
        job = workflow["jobs"]["build"]
        steps = job["steps"]

        def step_running(command):
            return next(step for step in steps if command in step.get("run", ""))

        build = step_running("buckyos-build ")
        install = step_running("buckyos-install ")
        verify = step_running("python -m buckyos_devkit.windows_crt ")
        archive = step_running("tar -czf ")
        self.assertLess(steps.index(build), steps.index(install))
        self.assertLess(steps.index(install), steps.index(verify))
        self.assertLess(steps.index(verify), steps.index(archive))

        flag = "BUCKYOS_WINDOWS_STATIC_CRT"
        self.assertEqual(build["env"][flag], "1")
        self.assertNotIn(flag, workflow.get("env", {}))
        self.assertNotIn(flag, job.get("env", {}))
        self.assertNotIn(flag, step_running("cargo test").get("env", {}))
        target = "${{ inputs.arch }}-pc-windows-msvc"
        self.assertIn(f"--app=cyfs-gateway --target={target}", build["run"])
        self.assertEqual(verify["working-directory"], "./src")
        self.assertIn("staged/buckyos", verify["run"])
        self.assertIn("--project bucky_project.yaml", verify["run"])
        self.assertIn("--app cyfs-gateway", verify["run"])
        self.assertIn(f"--target {target}", verify["run"])
        self.assertIn('--root "$payloadRoot"', verify["run"])
        self.assertFalse(verify.get("continue-on-error", False))

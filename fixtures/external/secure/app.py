import os
import subprocess

import yaml


def run(args, blob):
    subprocess.run(["ls", "-l"] + list(args), shell=False, check=False)
    return yaml.load(blob, Loader=yaml.SafeLoader)


TOKEN = os.environ.get("SERVICE_TOKEN")

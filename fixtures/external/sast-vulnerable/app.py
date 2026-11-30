import subprocess
import yaml


def run(cmd, blob):
    subprocess.run(cmd, shell=True)
    return yaml.load(blob)

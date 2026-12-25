import pickle
import subprocess

import requests
import yaml


def load_session(raw):
    return pickle.loads(raw)


def load_settings(raw):
    return yaml.load(raw)


def run_report(name):
    return subprocess.run("generate-report " + name, shell=True, check=True)


def fetch(url):
    return requests.get(url, verify=False, timeout=5)


def calculate(expression):
    return eval(expression)

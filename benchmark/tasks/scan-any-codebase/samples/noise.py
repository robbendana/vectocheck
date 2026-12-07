import os, json

def load_config(path):
    with open(path) as f:
        return json.load(f)

class Logger:
    def __init__(self, name):
        self.name = name
    def info(self, msg):
        print(f"[{self.name}] {msg}")

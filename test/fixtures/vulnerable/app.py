import yaml
from jinja2 import Environment

env = Environment(autoescape=False)

data = yaml.load("safe: false")

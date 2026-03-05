# Configuration file for the Sphinx documentation builder.
#
# For the full list of built-in configuration values, see the documentation:
# https://www.sphinx-doc.org/en/master/usage/configuration.html

# -- Project information -----------------------------------------------------
project = 'xcpdump / xcp-dissect'
author = 'xcpdump contributors'
copyright = '2021–2026, Christoph Schueler'
release = '1.5'
version = '1.5'

# -- General configuration ---------------------------------------------------
extensions = [
    'sphinx.ext.autodoc',
    'sphinx.ext.napoleon',
    'sphinx.ext.viewcode',
    'sphinx.ext.intersphinx',
]

templates_path = ['_templates']
exclude_patterns = ['_build', 'Thumbs.db', '.DS_Store']

# -- Options for HTML output -------------------------------------------------
# Requires: pip install furo   (fallback: pip install sphinx-rtd-theme)
try:
    import furo  # noqa: F401
    html_theme = 'furo'
except ImportError:
    html_theme = 'sphinx_rtd_theme'

html_static_path = ['_static']

# -- Intersphinx mapping -----------------------------------------------------
intersphinx_mapping = {
    'python': ('https://docs.python.org/3', None),
    'scapy':  ('https://scapy.readthedocs.io/en/latest', None),
}

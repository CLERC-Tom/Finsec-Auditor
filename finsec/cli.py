import click

from finsec import __version__
from finsec.auditors.commands import audit, diff


@click.group()
@click.version_option(__version__, prog_name="finsec")
def cli():
    pass


cli.add_command(audit)
cli.add_command(diff)

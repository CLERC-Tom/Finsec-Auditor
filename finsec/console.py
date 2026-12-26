import json

import click
from rich.console import Console
from rich.markup import escape
from rich.table import Table

console = Console()


def table(title: str, columns: list[str], lines: list[list]) -> None:
    grid = Table(title=title, header_style="bold")
    for column in columns:
        grid.add_column(column)
    for line in lines:
        grid.add_row(*("" if cell is None else escape(str(cell)) for cell in line))
    console.print(grid)


def emit(data, columns: list[str], title: str, as_json: bool) -> None:
    if as_json:
        click.echo(json.dumps(data, indent=2, default=str))
        return
    table(title, columns, [[line.get(column) for column in columns] for line in data])

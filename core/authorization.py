
from rich.console import Console
from rich.prompt import Confirm

console = Console()


def confirm_authorization(target):
    console.print(
        f"\n[yellow]Target:[/yellow] {target}"
    )

    console.print(
        "[bold red]Warning:[/bold red] "
        "Only scan systems you own or have explicit permission to test."
    )

    approved = Confirm.ask(
        "Do you have authorization to test this target?",
        default=False
    )

    if not approved:
        console.print("[red]Assessment cancelled.[/red]")
        return False

    console.print("[green]Authorization confirmed.[/green]")
    return True


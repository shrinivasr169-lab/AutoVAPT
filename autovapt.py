
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt

from core.runner import run_assessment

console = Console()

BANNER = r"""
    _         _        __     _______  _______
   / \  _   _| |_ ___  \ \   / /_   _| |  ___|
  / _ \| | | | __/ _ \  \ \ / /  | |   | |__
 / ___ \ |_| | || (_) |  \ V /   | |   |  __|
/_/   \_\__,_|\__\___/    \_/    |_|   |____/
"""

def show_banner():
    console.print(BANNER, style="bold cyan")
    console.print(
        Panel(
            "[bold green]Automated Web Application Security Assessment[/bold green]\n"
            "Version: 1.0.0\n"
            "Authorized Security Testing Only",
            title="AutoVAPT",
            border_style="cyan"
        )
    )

def main():
    show_banner()

    while True:
        console.print("\n[bold yellow]Main Menu[/bold yellow]")
        console.print("1. Start Security Assessment")
        console.print("2. Tool Information")
        console.print("3. Exit")

        choice = Prompt.ask(
            "\nSelect an option",
            choices=["1", "2", "3"]
        )

        if choice == "1":
            target = Prompt.ask("Enter authorized target URL")
            run_assessment(target)

        elif choice == "2":
            console.print(
                "\n[cyan]AutoVAPT integrates 10 security assessment modules.[/cyan]"
            )

        else:
            console.print("\n[green]Exiting AutoVAPT. Goodbye![/green]")
            break


if __name__ == "__main__":
    main()

"""Entry point for SentinelOS."""

from sentinelos import __version__


def main() -> None:
    print(f"SentinelOS v{__version__} is starting...")
    print("No collectors yet - the System Watcher arrives in v0.2.")


if __name__ == "__main__":
    main()



#     from sentinelos import __version__ takes the version number from __init__.py.
# def main() -> None: defines a function named main. -> None means "this function returns nothing".
# f"...{__version__}..." is an f-string. The value of the variable is placed where the {} is.
# if __name__ == "__main__": is true only when you run this file directly, not when another file imports it.
# main() actually runs the function.
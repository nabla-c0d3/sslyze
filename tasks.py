import json
from pathlib import Path
from sys import platform

from invoke.context import Context
from invoke.exceptions import Exit
from invoke.tasks import task

from sslyze.__version__ import __version__

root_path = Path(__file__).parent.absolute()


@task
def test(ctx: Context) -> None:
    ctx.run("pytest --cov=sslyze --cov-fail-under 80 --durations 5")


@task
def lint(ctx: Context) -> None:
    ctx.run("ruff format .")
    ctx.run("ruff check . --fix")
    ctx.run("mypy .")


@task
def gen_doc(ctx: Context) -> None:
    docs_folder_path = root_path / "docs"
    dst_path = docs_folder_path / "documentation"
    ctx.run(f"python -m sphinx -v -b html {docs_folder_path} {dst_path}")


@task
def release(ctx: Context) -> None:
    response = input(f'Release version "{__version__}" ? y/n')
    if response.lower() != "y":
        print("Cancelled")
        return

    # Ensure the table of cipher suites matches the version of nassl
    from scripts.generate_testable_cipher_suites import is_table_up_to_date

    if not is_table_up_to_date():
        raise Exit("The table of cipher suites is outdated: run `invoke gen-cipher-suites` and commit the result")

    # Ensure the JSON schema matches the current JSON output models
    if JSON_SCHEMA_PATH.read_text() != _generate_json_schema_file_content():
        raise Exit("The JSON schema is outdated: run `invoke gen-json-schema` and commit the result")

    # Ensure the latest trust stores have been committed
    ctx.run("python -m sslyze --update_trust_stores")
    result = ctx.run("git diff --quiet HEAD -- sslyze/plugins/certificate_info/trust_stores/pem_files", warn=True)
    if not result or result.failed:
        raise Exit("The trust stores were outdated and have been updated: commit the result")

    # Ensure the API samples work
    ctx.run("python api_sample.py")

    # Add the git tag
    ctx.run(f"git tag -a {__version__} -m '{__version__}'")
    ctx.run("git push --tags")

    # Upload to Pypi
    ctx.run("python -m build")
    sdist_path = root_path / "dist" / f"sslyze-{__version__}.tar.gz"
    wheel_path = root_path / "dist" / f"sslyze-{__version__}-py3-none-any.whl"
    ctx.run(f"twine upload {sdist_path} {wheel_path}")


@task
def build_exe(ctx: Context) -> None:
    if platform != "win32":
        raise OSError("Can only be used on Windows")
    # WARNING(AD): This does not work well within a pipenv and the system's Python should be used
    ctx.run("python setup.py build_exe")


JSON_SCHEMA_PATH = root_path / "json_output_schema.json"


def _generate_json_schema_file_content() -> str:
    from sslyze.json.json_output import SslyzeOutputAsJson

    json_schema = SslyzeOutputAsJson.model_json_schema()
    return json.dumps(json_schema, indent=2)


@task
def gen_json_schema(ctx: Context) -> None:
    JSON_SCHEMA_PATH.write_text(_generate_json_schema_file_content())


@task
def gen_cipher_suites(ctx: Context) -> None:
    from scripts.generate_testable_cipher_suites import TABLE_PATH, generate_table_file_content

    TABLE_PATH.write_text(generate_table_file_content())

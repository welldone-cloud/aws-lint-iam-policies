import csv
import datetime
import html
import json
import os
import pathlib
import re
import string
import sys
import threading
import time
import urllib.parse

import jinja2
import pandas
import plotly.express

RESULTS_DIRECTORY_NAME = "results"

RESULTS_FILE_NAME = "results_{}.{}"

RESULTS_FILE_HTML_TEMPLATE_PATH = os.path.join(
    pathlib.Path(__file__).parent.parent, "resources", "results_html_template.jinja2"
)

HTML_FONT_FAMILY = "Verdana, sans-serif"

POLICIES_DIRECTORY_NAME = "policies_{}"

TIMESTAMP_FORMAT = "%Y%m%d%H%M%S"

VALID_FILE_NAME_CHARACTERS = string.ascii_letters + string.digits + "_+=,.@-"


class ResultCollector:
    @staticmethod
    def _escape_csv_formula_characters(value):
        formula_characters = ("=", "+", "-", "@")
        if isinstance(value, str) and value.lstrip().startswith(formula_characters):
            return "'" + value
        return value

    @staticmethod
    def _to_safe_href_url(url):
        url = url.strip()
        try:
            parsed = urllib.parse.urlsplit(url)
            if parsed.scheme.lower() == "https" and bool(parsed.netloc):
                return url
        except ValueError:
            pass
        return ""

    @staticmethod
    def _get_div_element_for_plotly_figure(figure):
        return plotly.io.to_html(figure, include_plotlyjs=False, config={"displayModeBar": False}, full_html=False)

    @staticmethod
    def _get_treemap_chart_html(data, path, values):
        figure = plotly.express.treemap(data, path=path, values=values)
        figure.update_traces(root_color="lightgrey", hovertemplate="category=%{label}<br />count=%{value}")
        figure.update_layout(
            margin={"t": 25, "l": 30, "r": 70, "b": 10},
            showlegend=False,
            font={"family": HTML_FONT_FAMILY},
        )
        return ResultCollector._get_div_element_for_plotly_figure(figure)

    @staticmethod
    def _get_bar_chart_html(data, x_axis, y_axis):
        figure = plotly.express.bar(data, x=x_axis, y=y_axis, color=x_axis)
        figure.update_layout(
            xaxis={"title": None, "fixedrange": True},
            yaxis={"title": {"text": y_axis}, "fixedrange": True},
            margin={"t": 25, "l": 90, "r": 70, "b": 10},
            showlegend=False,
            font={"family": HTML_FONT_FAMILY},
        )
        return ResultCollector._get_div_element_for_plotly_figure(figure)

    @staticmethod
    def _get_pie_chart_html(data, names, values):
        figure = plotly.express.pie(data, names=names, values=values)
        figure.update_traces(textinfo="label+percent")
        figure.update_layout(
            margin={"t": 25, "l": 30, "r": 70, "b": 10},
            showlegend=False,
            font={"family": HTML_FONT_FAMILY},
        )
        return ResultCollector._get_div_element_for_plotly_figure(figure)

    def __init__(self, account_id, principal, scope, exclude_finding_issue_codes, include_finding_issue_codes):
        self._exclude_finding_issue_codes = exclude_finding_issue_codes
        self._include_finding_issue_codes = include_finding_issue_codes
        self._json_policies = {}
        self._write_policy_file_lock = threading.Lock()

        # Ensure the results directory exists
        self._results_directory = os.path.join(pathlib.Path(__file__).parent.parent, RESULTS_DIRECTORY_NAME)
        try:
            os.mkdir(self._results_directory)
        except FileExistsError:
            pass

        # Set forth a unique run timestamp and create the policies directory
        while True:
            self._run_timestamp = datetime.datetime.now(datetime.UTC).strftime(TIMESTAMP_FORMAT)
            self._policies_directory = os.path.join(
                self._results_directory, POLICIES_DIRECTORY_NAME.format(self._run_timestamp)
            )
            try:
                os.mkdir(self._policies_directory)
                break
            except FileExistsError:
                time.sleep(0.1)

        # Prepare the result collection JSON structure
        self._result_collection = {
            "_metadata": {
                "invocation": " ".join(sys.argv),
                "account_id": account_id,
                "principal": principal,
                "scope": scope.name,
                "run_timestamp": self._run_timestamp,
                "number_of_policies_analyzed": 0,
                "errors": [],
            },
            "results": [],
        }

    def _write_json_result_file(self):
        json_file_name = os.path.join(self._results_directory, RESULTS_FILE_NAME.format(self._run_timestamp, "json"))
        with open(json_file_name, "w", encoding="utf-8") as out_file:
            json.dump(self._result_collection, out_file, indent=2)

    def _write_csv_result_file(self):
        csv_file_name = os.path.join(self._results_directory, RESULTS_FILE_NAME.format(self._run_timestamp, "csv"))
        with open(csv_file_name, "w", newline="", encoding="utf-8") as csvfile:
            fieldnames = (
                "account_id",
                "region",
                "source_service",
                "resource_type",
                "resource_name",
                "resource_arn",
                "finding_type",
                "finding_issue_code",
                "finding_description",
                "finding_link",
                "policy_type",
                "policy_file_name",
            )
            csv_writer = csv.DictWriter(csvfile, fieldnames=fieldnames, quoting=csv.QUOTE_ALL)
            csv_writer.writeheader()
            for result in self._result_collection["results"]:
                csv_writer.writerow(
                    {key: ResultCollector._escape_csv_formula_characters(value) for key, value in result.items()}
                )

    def _write_html_result_file(self):
        unique_finding_issue_codes = []
        unique_account_ids = []
        results_by_finding_issue_code = None
        results_by_resource_type = None
        results_by_account_id = None
        results_by_region = None
        json_policies_html_encoded = {}

        if self._result_collection["results"]:
            results_df = pandas.DataFrame(self._result_collection["results"])
            unique_finding_issue_codes = sorted(results_df["finding_issue_code"].unique())
            unique_account_ids = sorted(results_df["account_id"].unique())

            # Create figure "results by finding_issue_code"
            results_by_finding_issue_code_df = (
                results_df.groupby(["finding_type", "finding_issue_code"]).size().reset_index(name="count")
            )
            results_by_finding_issue_code = ResultCollector._get_treemap_chart_html(
                results_by_finding_issue_code_df,
                [plotly.express.Constant("ALL"), "finding_type", "finding_issue_code"],
                "count",
            )

            # Create figure "results by resource_type"
            results_by_resource_type_df = results_df["resource_type"].value_counts().reset_index()
            results_by_resource_type = ResultCollector._get_bar_chart_html(
                results_by_resource_type_df, "resource_type", "count"
            )

            # Create figure "results by account_id"
            results_by_account_id_df = results_df["account_id"].value_counts().reset_index()
            results_by_account_id = ResultCollector._get_pie_chart_html(
                results_by_account_id_df,
                "account_id",
                "count",
            )

            # Create figure "results by region"
            results_by_region_df = results_df["region"].value_counts().reset_index()
            results_by_region = ResultCollector._get_bar_chart_html(results_by_region_df, "region", "count")

            # Prepare JSON policies for embedding into HTML
            referenced_policy_file_names = set(results_df["policy_file_name"])
            json_policies_html_encoded = {
                key: html.escape(self._json_policies[key])
                for key in self._json_policies
                if key in referenced_policy_file_names
            }

        # Render HTML template and write output
        with open(RESULTS_FILE_HTML_TEMPLATE_PATH) as template_file:
            jinja_template = jinja2.Template(
                template_file.read(),
                autoescape=True,
                trim_blocks=True,
                lstrip_blocks=True,
            )
        html_file_name = os.path.join(self._results_directory, RESULTS_FILE_NAME.format(self._run_timestamp, "html"))

        with open(html_file_name, "w", encoding="utf-8") as out_file:
            out_file.write(
                jinja_template.render(
                    to_safe_href_url=self._to_safe_href_url,
                    font_family=HTML_FONT_FAMILY,
                    invocation=self._result_collection["_metadata"]["invocation"],
                    account_id=self._result_collection["_metadata"]["account_id"],
                    principal=self._result_collection["_metadata"]["principal"],
                    scope=self._result_collection["_metadata"]["scope"],
                    run_timestamp=self._result_collection["_metadata"]["run_timestamp"],
                    number_of_policies_analyzed=self._result_collection["_metadata"]["number_of_policies_analyzed"],
                    errors=self._result_collection["_metadata"]["errors"],
                    results_by_finding_issue_code=results_by_finding_issue_code,
                    results_by_resource_type=results_by_resource_type,
                    results_by_account_id=results_by_account_id,
                    results_by_region=results_by_region,
                    unique_finding_issue_codes=unique_finding_issue_codes,
                    unique_account_ids=unique_account_ids,
                    results=self._result_collection["results"],
                    json_policies=json_policies_html_encoded,
                )
            )

    def submit_error(self, msg):
        print(msg)
        self._result_collection["_metadata"]["errors"].append(msg.strip())

    def submit_policy(self, account_id, region, source_service, resource_type, resource_name, policy_document):
        policy_document = json.dumps(json.loads(policy_document), indent=2)

        # Some AWS resources can have multiple policies attached or are allowed to have the same name, while using
        # different IDs. In case of file name collisions, an index is put at the end of the file name. The lock
        # prevents TOCTOU races between threads, which can occur because different policy types may use the same
        # resource type (e.g. SCPs and RCPs both use "AWS::Organizations::Policy").
        with self._write_policy_file_lock:
            file_index = 0
            while True:
                suffix = "" if file_index == 0 else f"_{file_index}"
                policy_file_name = f"{account_id}_{region}_{source_service}_{resource_type}_{resource_name}{suffix}"
                policy_file_name = re.sub(
                    "_+",
                    "_",
                    "".join(char if char in VALID_FILE_NAME_CHARACTERS else "_" for char in policy_file_name),
                )
                policy_file_name += ".json"
                policy_file = os.path.join(self._policies_directory, policy_file_name)
                if os.path.isfile(policy_file):
                    file_index += 1
                    continue
                break

            # Write policy document to file
            with open(policy_file, "w", encoding="utf-8") as out_file:
                out_file.write(policy_document)

        # Keep a copy of the policy document in memory for HTML output
        self._json_policies[policy_file_name] = policy_document

        return policy_file_name

    def submit_result(self, result, disabled_finding_issue_codes):
        # Skip if finding issue code should not be reported, either because set forth by the policy type implementation
        # or because of include or exclude arguments
        finding_issue_code = result["finding_issue_code"]
        if finding_issue_code in disabled_finding_issue_codes:
            return
        if finding_issue_code in self._exclude_finding_issue_codes:
            return
        if self._include_finding_issue_codes and finding_issue_code not in self._include_finding_issue_codes:
            return
        self._result_collection["results"].append(result)

    def write_result_files(self):
        self._result_collection["_metadata"]["number_of_policies_analyzed"] = len(self._json_policies)
        self._result_collection["results"].sort(
            key=lambda val: (
                val["account_id"],
                val["region"],
                val["source_service"],
                val["resource_type"],
                val["resource_name"],
            )
        )
        self._write_json_result_file()
        self._write_csv_result_file()
        self._write_html_result_file()

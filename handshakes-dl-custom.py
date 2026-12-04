import logging
import os
from datetime import datetime 
from pathlib import Path

import pwnagotchi
import pwnagotchi.plugins as plugins

from flask import render_template_string, send_from_directory
from werkzeug.security import safe_join


DEFAULT_HANDSHAKE_DIR = "/etc/pwnagotchi/handshakes"
PLUGIN_NAME = os.path.splitext(os.path.basename(__file__))[0]

TEMPLATE = """
{% extends "base.html" %}
{% set active_page = "handshakes" %}

{% block title %}
    {{ title }}
{% endblock %}

{% block styles %}
    {{ super() }}
    <style>
        #filter {
            width: 100%;
            font-size: 16px;
            padding: 12px 20px 12px 40px;
            border: 1px solid #ddd;
            margin-bottom: 12px;
        }
    </style>
{% endblock %}
{% block script %}
    var shakeList = document.getElementById("list");
    var filter = document.getElementById("filter");

    filter.onkeyup = function() {
        document.body.style.cursor = "progress";
        var filterVal = filter.value.toUpperCase();
        var items = shakeList.getElementsByTagName("li");
        for (var i = 0; i < items.length; i++) {
            var txtValue = items[i].textContent || items[i].innerText;
            if (txtValue.toUpperCase().indexOf(filterVal) > -1) {
                items[i].style.display = "list-item";
            } else {
                items[i].style.display = "none";
            }
        }
        document.body.style.cursor = "default";
    }

{% endblock %}

{% block content %}
    <input
        type="text"
        id="filter"
        placeholder="Search for ..."
        title="Type in a filter">
    <p>Total: {{ handshakes|length }}</p>
    <ul id="list" data-role="listview" style="list-style-type:disc;">
        {% for handshake in handshakes %}
            {% set encoded_name = handshake.name|urlencode %}
            <li class="file">
                <a href="/plugins/{{ plugin_name }}/{{ encoded_name }}">
                    {{ handshake.name }}</a>
                ({{ handshake.size }}, {{ handshake.date }})
            </li>
        {% endfor %}
    </ul>
{% endblock %}
"""


def human_size(num_bytes):
    if num_bytes < 1024:
        return "%d B" % num_bytes
    if num_bytes < 1024 * 1024:
        return "%g KB" % round(num_bytes / 1024, 1)
    return "%g MB" % round(num_bytes / (1024 * 1024), 1)


class HandshakesDLCustom(plugins.Plugin):
    __author__ = "@sayakb, modified by @ifcpp"
    __version__ = "0.4.0"
    __license__ = "GPL3"
    __description__ = "Download handshake captures from web-ui."

    def __init__(self):
        self.ready = False
        self.config = {}

    def on_loaded(self):
        logging.info("[HandshakesDL] plugin loaded")

    def on_config_changed(self, config):
        self.config = config
        self.ready = True

    def _list_handshakes(self, handshake_dir):
        files = []
        for ext in ("*.pcapng", "*.pcap"):
            for path in Path(handshake_dir).glob(ext):
                try:
                    files.append((path, path.stat()))
                except OSError:
                    continue

        files.sort(key=lambda item: item[1].st_mtime, reverse=True)

        return [
            {
                "name": path.name,
                "size": human_size(stat.st_size),
                "date": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M"),
            }
            for path, stat in files
        ]

    def on_webhook(self, path, _request):
        if not self.ready:
            return "Plugin not ready", 503

        handshake_dir = (
            self.config
            .get("bettercap", {})
            .get("handshakes", DEFAULT_HANDSHAKE_DIR)
        )

        if path == "/" or not path:
            return render_template_string(
                TEMPLATE,
                title="Handshakes | " + pwnagotchi.name(),
                handshakes=self._list_handshakes(handshake_dir),
                plugin_name=PLUGIN_NAME,
            )

        file_path = safe_join(handshake_dir, path)
        if file_path is None or not os.path.isfile(file_path):
            return "Not found", 404

        logging.info("[HandshakesDL] serving %s", file_path)
        return send_from_directory(handshake_dir, path, as_attachment=True)

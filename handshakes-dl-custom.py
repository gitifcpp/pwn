import glob
import logging
import os
import time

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
    <input type="text" id="filter" placeholder="Search for ..." title="Type in a filter">
    <p>Total: {{ handshakes|length }}</p>
    <ul id="list" data-role="listview" style="list-style-type:disc;">
        {% for handshake in handshakes %}
            <li class="file">
                <a href="/plugins/{{ plugin_name }}/{{ handshake.name|urlencode }}">
                    {{ handshake.name }}</a>
                ({{ handshake.size }}, {{ handshake.date }})
            </li>
        {% endfor %}
    </ul>
{% endblock %}
"""


def human_size(num_bytes):
    value = float(num_bytes)
    unit = "B"
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            break
        value /= 1024
    if unit == "B":
        return "%.0f %s" % (value, unit)
    return "%.1f %s" % (value, unit)


class HandshakesDLCustom(plugins.Plugin):
    __author__ = "@sayakb, modified by @ifcpp"
    __version__ = "0.3.0"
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

    def _handshake_dir(self):
        bettercap = self.config.get("bettercap", {})
        return bettercap.get("handshakes", DEFAULT_HANDSHAKE_DIR)

    def _list_handshakes(self, handshake_dir):
        files = glob.glob(os.path.join(handshake_dir, "*.pcapng"))
        files += glob.glob(os.path.join(handshake_dir, "*.pcap"))

        entries = []
        for path in files:
            try:
                info = os.stat(path)
            except OSError:
                continue
            entry = {
                "name": os.path.basename(path),
                "size": human_size(info.st_size),
                "date": time.strftime(
                    "%Y-%m-%d %H:%M", time.localtime(info.st_mtime)),
            }
            entries.append((info.st_mtime, entry))
        entries.sort(key=lambda item: item[0], reverse=True)
        return [item[1] for item in entries]

    def on_webhook(self, path, _request):
        if not self.ready:
            return "Plugin not ready"

        handshake_dir = self._handshake_dir()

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

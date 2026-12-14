from io import BytesIO

from flask import Request


class ProtectedUploadRequest(Request):
    """Keep bounded crypto uploads in memory instead of Werkzeug's temporary files."""

    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        if self.blueprint == "crypto":
            return BytesIO()
        return super()._get_file_stream(total_content_length, content_type, filename, content_length)

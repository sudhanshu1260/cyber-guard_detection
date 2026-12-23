
import hashlib


class FileHashAnalyzer:

    def analyze_file(self, uploaded_file):

        # Check 1: File validation
        if uploaded_file is None:
            return {
                "valid": False,
                "message": "No file uploaded."
            }

        try:
            # Read file content
            file_data = uploaded_file.getvalue()

            # File information
            file_name = uploaded_file.name
            file_size = len(file_data)

            # Check 2: Generate hashes
            md5_hash = hashlib.md5(file_data).hexdigest()

            sha1_hash = hashlib.sha1(file_data).hexdigest()

            sha256_hash = hashlib.sha256(file_data).hexdigest()

            sha512_hash = hashlib.sha512(file_data).hexdigest()

            # Return results
            return {
                "valid": True,
                "file_name": file_name,
                "file_size": file_size,
                "md5": md5_hash,
                "sha1": sha1_hash,
                "sha256": sha256_hash,
                "sha512": sha512_hash
            }

        except Exception as error:

            return {
                "valid": False,
                "message": str(error)
            }

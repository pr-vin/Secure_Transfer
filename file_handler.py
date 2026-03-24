from pathlib import Path

from docx import Document


def read_file_as_bytes(filepath: str) -> bytes:
    path = Path(filepath)
    suffix = path.suffix.lower()

    if suffix == ".txt":
        return path.read_bytes()

    if suffix == ".docx":
        document = Document(str(path))
        text = "\n".join(paragraph.text for paragraph in document.paragraphs)
        return text.encode("utf-8")

    raise ValueError("Unsupported file type. Only .txt and .docx are allowed.")


def write_bytes_to_file(data: bytes, output_path: str):
    path = Path(output_path)
    suffix = path.suffix.lower()

    if suffix == ".txt":
        path.write_bytes(data)
        return

    if suffix == ".docx":
        text = data.decode("utf-8", errors="replace")
        document = Document()
        for line in text.split("\n"):
            document.add_paragraph(line)
        document.save(str(path))
        return

    raise ValueError("Unsupported output type. Use .txt or .docx.")

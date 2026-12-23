// Browser saves it as file.
export function save(name: string, contents: BlobPart): void {
    const url = URL.createObjectURL(new Blob([contents]));
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 60_000); // Safari reads after click returns
}

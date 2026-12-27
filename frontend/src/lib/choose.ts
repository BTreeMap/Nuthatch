// Null: closed without a file.
export function choose(accept: string): Promise<File | null> {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = accept;
    input.hidden = true;
    document.body.append(input); // Safari on iOS may tell nothing about one outside page
    return new Promise<File | null>((done) => {
        input.onchange = () => done(input.files?.[0] ?? null);
        input.oncancel = () => done(null);
        input.click();
    }).finally(() => input.remove());
}

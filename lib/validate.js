function isValidDomain(domain) {
    if (typeof domain !== "string") return false;
    if (domain.length === 0 || domain.length > 253) return false;

    const labels = domain.split(".");

    if (labels.length < 2) return false;

    return labels.every(label => {
        return (
            label.length >= 1 &&
            label.length <= 63 &&
            /^[a-zA-Z0-9-]+$/.test(label) &&
            /^[a-zA-Z0-9]/.test(label) &&
            /[a-zA-Z0-9]$/.test(label)
        );
    });
}

module.exports = { isValidDomain };

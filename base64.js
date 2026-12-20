const maxDocumentSize = 5 * 1024 * 1024;
const maxBase64Length = 4 * Math.ceil(maxDocumentSize / 3);

const isValidBase64 = value => {
  if (typeof value !== 'string' || value.length === 0 ||
      value.length > maxBase64Length || value.length % 4 !== 0) {
    return false;
  }
  return Buffer.from(value, 'base64').toString('base64') === value;
};

module.exports = { isValidBase64 };

const path = require('node:path');
const { isValidBase64 } = require('./base64');

const maxProofSize = 5 * 1024 * 1024;
const maxProofBase64Length = 4 * Math.ceil(maxProofSize / 3);
const mimeTypes = {
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png'
};

const decodeDeliveryProof = proof => {
  if (!proof || typeof proof !== 'object' ||
      typeof proof.name !== 'string' || proof.name.length > 255 ||
      typeof proof.contentType !== 'string' || typeof proof.data !== 'string') {
    return { error: 'Upload a JPEG or PNG delivery photo.' };
  }

  const extension = path.extname(path.basename(proof.name)).toLowerCase();
  const contentType = mimeTypes[extension];
  if (!contentType || proof.contentType !== contentType) {
    return { error: 'Delivery photos must be valid JPEG or PNG images.' };
  }
  if (proof.data.length > maxProofBase64Length) {
    return { error: 'The delivery photo must be 5 MB or smaller.' };
  }
  if (!isValidBase64(proof.data)) return { error: 'Delivery photos must be valid JPEG or PNG images.' };

  const contents = Buffer.from(proof.data, 'base64');
  if (!contents.length || contents.length > maxProofSize) {
    return { error: 'The delivery photo must be 5 MB or smaller.' };
  }

  const validSignature = extension === '.png'
    ? contents.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))
    : contents.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]));
  if (!validSignature) return { error: 'The uploaded file is not a valid JPEG or PNG image.' };

  return {
    value: {
      extension,
      contentType,
      contents,
      size: contents.length
    }
  };
};

module.exports = { decodeDeliveryProof };

export const SOCIAL_IMAGE_PREFIX = "https://leakycompute.mahdihedhli.com/assets/leakycompute-social-preview.png?v=";
const IMAGE_META_FIELDS = ['property="og:image"', 'property="og:image:secure_url"', 'name="twitter:image"'];

export function socialImageVersion(html) {
  const tags = html.match(/<meta\b[^>]*>/g) ?? [];
  const versions = IMAGE_META_FIELDS.map((field) => {
    const attribute = new RegExp(`\\s${field}(?=[\\s/>])`);
    const matches = tags.filter((tag) => attribute.test(tag));
    const url = matches[0]?.match(/\scontent="([^"]*)"/)?.[1];
    const version = url?.startsWith(SOCIAL_IMAGE_PREFIX) ? url.slice(SOCIAL_IMAGE_PREFIX.length) : "";
    if (matches.length !== 1 || !/^(?:\d{14}|[a-f0-9]{64})$/.test(version)) {
      throw new Error(`index.html must contain one valid social-card URL for ${field}`);
    }
    return version;
  });
  if (new Set(versions).size !== 1) {
    throw new Error("all social metadata must reference the same versioned card");
  }
  return versions[0];
}

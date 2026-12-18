export function metadefenderConfigured(): boolean {
  return Boolean((process.env.METADEFENDER_API_KEY || '').trim());
}

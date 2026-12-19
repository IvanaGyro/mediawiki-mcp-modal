import { Request as MwnRequest } from "mwn/build/core.js";

// The Worker bundle resolves mwn's form-data dependency to the Web FormData
// shim. mwn's Node serializer calls getLength/getHeaders on that object.
MwnRequest.prototype.handlePostMultipartFormData = async function () {
  const form = new FormData();
  for (const [key, value] of Object.entries(this.apiParams)) {
    if (value !== null && typeof value === "object" && "stream" in value) {
      const bytes: unknown = value.stream;
      if (!(bytes instanceof Uint8Array) || !("name" in value) || typeof value.name !== "string") {
        throw new Error("Worker uploads require an in-memory file");
      }
      form.append(key, new Blob([new Uint8Array(bytes)]), value.name);
    } else {
      form.append(key, String(value));
    }
  }
  this.requestParams.data = form;
  // Axios removes the bare media type so fetch can add the actual boundary.
  this.requestParams.headers = { ...this.requestParams.headers, "Content-Type": "multipart/form-data" };
};

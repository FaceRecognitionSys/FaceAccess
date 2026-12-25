import {defineConfig} from "vite";

export default defineConfig({
  build:{rolldownOptions:{input:{administration:"index.html",subject:"subject.html",notifications:"notifications.html"}}},
});

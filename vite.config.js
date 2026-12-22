import managed from "./scripts/managed-preview.js";
import { defineConfig } from "vite";
import tailwindcss from "@tailwindcss/vite";
const preview = process.env.SITES_MANAGED_LINUX_CONTAINER === "1";
export default defineConfig({
  plugins: [tailwindcss(), preview && managed()],
  server: preview ? {} : {
    host:"127.0.0.1",port:5173,strictPort:true,
    proxy: { "/api":{ target:"http://127.0.0.1:8000",changeOrigin:true,
      configure(proxy){
        proxy.on("proxyReq",(out,input)=>{
          if(input.headers.origin==="http://127.0.0.1:5173")out.setHeader("origin","http://127.0.0.1:8000")
        })
      }
    } }
  },
  build: { chunkSizeWarningLimit: 800 },
});

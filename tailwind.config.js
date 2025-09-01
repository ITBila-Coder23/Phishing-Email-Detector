/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx,ts,tsx}"],
  theme: {
    extend: {
      colors: { dark: "#0f172a", cyber: "#38bdf8", warn: "#f59e0b", danger: "#ef4444", ok: "#22c55e" }
    },
  },
  plugins: [],
}

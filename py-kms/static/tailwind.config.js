/** @type {import('tailwindcss').Config} */
module.exports = {
  content: {
    relative: true,
    files: [
      "../templates/**/*.html",
      "./js/**/*.js",
    ],
  },
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        'tog-primary': '#2563eb',
        'tog-primary-dark': '#3b82f6',
        'tog-secondary': '#1e40af',
        'tog-dark': '#1f2937',
        'tog-darker': '#111827',
      },
    },
  },
  plugins: [],
}

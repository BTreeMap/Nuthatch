import type { Face } from "#kit/Animal.tsx";

// icon/mark.svg in parts, so nuthatch can close its eye.
export const nuthatch: Face = {
    name: "Nuthatch",
    shape: <path d="M9.19 42.19C6.54 35.03 5.59 30.41 5.31 25.9C2.99 16.74 7.21 10.55 13.23 9.59C16.3 9.11 18.96 10.2 20.72 12.41L27.22 13.77L21.87 16.89C22.46 19.29 24.49 21.13 25.66 24.42C26.86 27.91 27.42 32.8 27.58 39.28Z" />,
    details: <path d="M23.45 14.58C19.51 12.93 15.58 12.79 12.39 14.49C9.17 16.08 6.39 19.02 3.57 23.15L4.41 28.43C8.26 22.62 11.92 19.77 15.36 18.25C18.21 17.04 20.87 16.07 23.45 14.58Z" />,
    eyes: [[15.82, 15.68]],
    eye: 1.12,
    light: true,
};

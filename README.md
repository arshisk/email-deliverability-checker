
# Email Deliverability Checker

A free, personal project that checks email DNS configuration and helps identify potential email deliverability issues.

## Features

- Domain name validation
- MX record lookup
- SPF record detection
- DMARC record detection and basic policy extraction
- JSON API responses
- Health check endpoint

## Tech Stack

- Node.js
- Express.js
- DNS module
- JavaScript

## Getting Started

### 1. Clone the repository

git clone YOUR_REPOSITORY_URL

### 2. Navigate into the project

cd email-deliverability-checker

### 3. Install dependencies

npm install

### 4. Start the server

node server.js

The server runs at:

http://localhost:3000

## API Endpoints

### Health Check

GET /health

### Domain Check

POST /api/check

Request body:

{
  "domain": "google.com"
}

## Project Status

Currently under development. DKIM checking, scoring, AI explanations, frontend, and additional security features are planned.

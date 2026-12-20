FROM node:26-slim

ARG FIREBASE_TOOLS_VERSION=16.0.1 # renovate: datasource=npm depName=firebase-tools

# The Auth emulator is part of firebase-tools and needs no Java (only the
# Firestore/Storage emulators do).
RUN npm install --global --no-audit --no-fund firebase-tools@${FIREBASE_TOOLS_VERSION}

WORKDIR /srv
COPY firebase.json .

EXPOSE 9099
CMD ["firebase", "emulators:start", "--only", "auth", "--project", "demo-iamigrate"]

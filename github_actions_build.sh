#!/bin/bash
set -e

echo test 

# Build dotnet and deps
source env.sh 
cd icu && ./build_icu.sh
cd ..
./build_mono.sh

# Prepare sdk release
./gather_sdk.sh

# Skipped demo build (Release SDK only)

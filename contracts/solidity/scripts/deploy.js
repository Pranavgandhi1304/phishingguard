// deploy.js - Advanced deployment with verification and configuration
const hre = require("hardhat");
const fs = require("fs");
const path = require("path");

async function main() {
    console.log("=".repeat(60));
    console.log("🛡️  PhishingGuard - Smart Contract Deployment");
    console.log("=".repeat(60));
    
    // Get network info
    const network = hre.network;
    console.log("\n📡 Network:", network.name);
    console.log("🔗 Chain ID:", (await hre.ethers.provider.getNetwork()).chainId);
    
    // Get deployer account
    const [deployer] = await hre.ethers.getSigners();
    console.log("👤 Deployer:", deployer.address);
    
    // Check deployer balance
    const balance = await hre.ethers.provider.getBalance(deployer.address);
    console.log("💰 Balance:", hre.ethers.formatEther(balance), "ETH");
    
    if (balance < hre.ethers.parseEther("0.01")) {
        console.error("❌ Insufficient balance for deployment!");
        process.exit(1);
    }
    
    console.log("\n" + "-".repeat(60));
    console.log("🚀 Starting Deployment...");
    console.log("-".repeat(60));
    
    // Deploy contract
    const PhishingBlacklist = await hre.ethers.getContractFactory("PhishingBlacklist");
    
    // Deploy with gas settings
    const blacklist = await PhishingBlacklist.deploy({
        gasLimit: 3000000,
        maxFeePerGas: hre.ethers.parseUnits("50", "gwei"),
        maxPriorityFeePerGas: hre.ethers.parseUnits("2", "gwei")
    });
    
    console.log("⏳ Waiting for deployment confirmation...");
    await blacklist.waitForDeployment();
    
    const contractAddress = await blacklist.getAddress();
    const deploymentTx = blacklist.deploymentTransaction();
    
    console.log("✅ Contract deployed successfully!");
    console.log("📄 Address:", contractAddress);
    console.log("🔢 Block:", await hre.ethers.provider.getBlockNumber());
    console.log("⛽ Gas Used:", deploymentTx.gasLimit.toString());
    console.log("💵 Tx Hash:", deploymentTx.hash);
    
    // Verify on Etherscan (if not local network)
    if (network.name !== "hardhat" && network.name !== "localhost") {
        console.log("\n" + "-".repeat(60));
        console.log("🔍 Verifying on Etherscan...");
        console.log("-".repeat(60));
        
        try {
            await hre.run("verify:verify", {
                address: contractAddress,
                constructorArguments: [],
            });
            console.log("✅ Verification successful!");
        } catch (error) {
            console.log("⚠️  Verification failed or skipped:", error.message);
            console.log("   You can verify manually on Etherscan");
        }
    }
    
    // Test initial functionality
    console.log("\n" + "-".repeat(60));
    console.log("🧪 Testing Initial Functionality...");
    console.log("-".repeat(60));
    
    // Check owner
    const owner = await blacklist.owner();
    console.log("👑 Owner:", owner);
    console.log("✓ Owner matches deployer:", owner === deployer.address);
    
    // Check if deployer is validator
    const isValidator = await blacklist.isValidator(deployer.address);
    console.log("✓ Deployer is validator:", isValidator);
    
    // Save comprehensive deployment info
    const deploymentInfo = {
        contractName: "PhishingBlacklist",
        address: contractAddress,
        abi: JSON.parse(PhishingBlacklist.interface.formatJson()),
        network: {
            name: network.name,
            chainId: Number((await hre.ethers.provider.getNetwork()).chainId)
        },
        deployer: deployer.address,
        deployment: {
            timestamp: new Date().toISOString(),
            blockNumber: await hre.ethers.provider.getBlockNumber(),
            gasLimit: deploymentTx.gasLimit.toString(),
            gasPrice: deploymentTx.gasPrice?.toString() || "EIP-1559",
            maxFeePerGas: deploymentTx.maxFeePerGas?.toString(),
            maxPriorityFeePerGas: deploymentTx.maxPriorityFeePerGas?.toString(),
            transactionHash: deploymentTx.hash
        },
        verification: {
            etherscanUrl: `https://${network.name}.etherscan.io/address/${contractAddress}`,
            verified: network.name !== "hardhat"
        }
    };
    
    // Save to multiple locations
    const outputs = [
        "deployment-info.json",
        path.join(__dirname, "../../backend/contract-config.json"),
        path.join(__dirname, "../../frontend/src/contract-config.json")
    ];
    
    outputs.forEach(outputPath => {
        try {
            fs.mkdirSync(path.dirname(outputPath), { recursive: true });
            fs.writeFileSync(outputPath, JSON.stringify(deploymentInfo, null, 2));
            console.log(`💾 Saved: ${outputPath}`);
        } catch (e) {
            console.log(`⚠️  Could not save to ${outputPath}: ${e.message}`);
        }
    });
    
    // Print summary
    console.log("\n" + "=".repeat(60));
    console.log("📋 DEPLOYMENT SUMMARY");
    console.log("=".repeat(60));
    console.log("Contract:  PhishingBlacklist");
    console.log("Address:   ", contractAddress);
    console.log("Network:   ", network.name);
    console.log("Explorer:  ", deploymentInfo.verification.etherscanUrl);
    console.log("Owner:     ", deployer.address);
    console.log("=".repeat(60));
    console.log("\n✨ Deployment complete! Update your .env files with:");
    console.log(`CONTRACT_ADDRESS=${contractAddress}`);
    console.log("\n🚀 Next steps:");
    console.log("   1. Update backend/.env with CONTRACT_ADDRESS");
    console.log("   2. Update frontend .env with contract address");
    console.log("   3. Add validators: npx hardhat run scripts/add-validators.js");
}

main()
    .then(() => process.exit(0))
    .catch((error) => {
        console.error("\n❌ Deployment failed:");
        console.error(error);
        process.exit(1);
    });
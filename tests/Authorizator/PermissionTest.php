<?php declare(strict_types=1);

/**
 * @testCase
 */

namespace Tests\Authorizator;

use Nette\Utils\FileSystem;
use Tester\Assert;
use Tester\TestCase;
use Tests\Resources\Acl;
use Tests\Resources\TestPermission;

require __DIR__ . '/../bootstrap.php';


final class PermissionTest extends TestCase
{
	public function testLoadResources(): void
	{
		$acl = (new TestPermission)->load(__DIR__ . '/../Resources/Acl', TempDir);

		$resources = $acl->getResources();
		sort($resources);
		Assert::same([Acl\ArticleResource::class, Acl\CommentResource::class], $resources);
	}


	public function testLoadResourcesTwice(): void
	{
		// regression: the second call threw "Resource already exists"
		$acl = new TestPermission;
		$acl->addResource(Acl\ArticleResource::class);
		$acl->load(__DIR__ . '/../Resources/Acl', TempDir);
		$acl->load(__DIR__ . '/../Resources/Acl', TempDir);
		Assert::count(2, $acl->getResources());
	}


	protected function tearDown(): void
	{
		FileSystem::delete(TempDir);
	}
}


(new PermissionTest)->run();
